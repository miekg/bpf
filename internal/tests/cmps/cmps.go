// Package cmps exercises package cmp and the builtin clear. The test runs
// Run both in the kernel and as plain Go and compares the results and what
// is left of the packet.
package cmps

import (
	"cmp"
	"encoding/binary"

	"github.com/miekg/bpf"
)

type point struct {
	x, y int32
	tag  uint8
}

var (
	hist  [8]uint64
	seen  = make(map[uint32]uint64, 64)
	other = make(map[uint8]point, 16)
	limit uint32
)

func mix(h, v uint64) uint64 {
	h ^= v
	h *= 0x100000001b3
	return h
}

// order is called with every integer type; it is compiled once for each.
func order[T cmp.Ordered](h uint64, a, b T) uint64 {
	h = mix(h, uint64(cmp.Compare(a, b)))
	if cmp.Less(a, b) {
		h = mix(h, 7)
	}
	return h
}

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	if len(pkt) < 48 {
		return 1
	}
	a, b := binary.BigEndian.Uint32(pkt[0:4]), binary.BigEndian.Uint32(pkt[4:8])
	if pkt[8]&1 != 0 {
		b = a
	}
	h := uint64(len(pkt))

	// Numbers, signed and not, of every width.
	h = order(h, a, b)
	h = order(h, int32(a), int32(b))
	h = order(h, uint8(a), uint8(b))
	h = order(h, int8(a), int8(b))
	h = order(h, uint16(a), uint16(b))
	h = order(h, int16(a), int16(b))
	h = order(h, uint64(a)<<20, uint64(b)<<20)
	h = order(h, int64(int32(a))<<20, int64(int32(b))<<20)
	h = order(h, int(a), -3)
	h = mix(h, uint64(cmp.Compare(a, 1000)))

	// Strings: parts of the packet, of a length the packet chooses.
	n, m := int(pkt[9]&7), int(pkt[10]&7)
	s, w := string(pkt[16:16+n]), string(pkt[24:24+m])
	h = mix(h, uint64(cmp.Compare(s, w)))
	h = mix(h, uint64(cmp.Compare(s, "go")))
	if cmp.Less(w, s) {
		h = mix(h, 11)
	}
	if cmp.Less("", s) {
		h = mix(h, 13)
	}

	// The first value that is not zero.
	x, y, z := uint32(pkt[11]&3), uint32(pkt[12]&3), a
	h = mix(h, uint64(cmp.Or(x, y, z)))
	h = mix(h, uint64(cmp.Or(x, 42)))
	h = mix(h, uint64(cmp.Or(limit, x, y)))
	h = mix(h, uint64(cmp.Or(int8(pkt[13]), -1)))
	h = mix(h, uint64(cmp.Or(x)))
	h = mix(h, uint64(cmp.Or[uint16]()))
	if cmp.Or(pkt[14]&1 != 0, pkt[15]&1 != 0) {
		h = mix(h, 17)
	}

	// clear on an array of the stack, whole and in part.
	var buf [16]byte
	copy(buf[:], pkt[16:32])
	lo, hi := int(pkt[32]&7), 8+int(pkt[33]&7)
	clear(buf[lo:hi])
	for _, c := range buf {
		h = mix(h, uint64(c))
	}
	clear(buf[:])
	for _, c := range buf {
		h = mix(h, uint64(c))
	}

	// On wider elements, and on structs.
	var wide [6]uint32
	for i := range wide {
		wide[i] = a + uint32(i)
	}
	clear(wide[int(pkt[34]&3):])
	for _, c := range wide {
		h = mix(h, uint64(c))
	}
	var pts [4]point
	for i := range pts {
		pts[i] = point{x: int32(a), y: int32(i), tag: pkt[35]}
	}
	clear(pts[1:int(1+pkt[36]&3)])
	for _, p := range pts {
		h = mix(h, uint64(uint32(p.x))^uint64(uint32(p.y))<<32^uint64(p.tag)<<40)
	}

	// On a package-level array.
	hist[a&7] += uint64(b)
	if pkt[37]&3 == 0 {
		clear(hist[:])
	}
	for _, c := range hist {
		h = mix(h, c)
	}

	// On the packet itself.
	clear(pkt[40 : 40+int(pkt[38]&7)])
	var none []byte
	clear(none)

	// On maps: every entry goes.
	seen[a&31] += 1
	seen[b&31] += 2
	other[uint8(a)&7] = point{x: int32(b)}
	if pkt[39]&7 == 0 {
		clear(seen)
	}
	if pkt[39]&7 == 1 {
		clear(other)
	}
	// Keep the loop counters separate from the map keys for the verifier.
	for k := 0; k < 32; k++ {
		h = mix(h, seen[uint32(k)])
	}
	for k := 0; k < 8; k++ {
		h = mix(h, uint64(uint32(other[uint8(k)].x)))
	}

	return uint32(h) | 2
}
