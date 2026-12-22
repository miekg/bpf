// Package sprintf exercises bpf.Sprintf. The test runs Run both in the
// kernel and as plain Go and compares the results: what the text is, and
// how long.
package sprintf

import (
	"encoding/binary"

	"github.com/miekg/bpf"
)

func mix(h, v uint64) uint64 {
	h ^= v
	h *= 0x100000001b3
	return h
}

func sum(h uint64, b []byte, n int) uint64 {
	h = mix(h, uint64(n))
	for _, c := range b {
		h = mix(h, uint64(c))
	}
	return h
}

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	if len(pkt) < 64 {
		return 1
	}
	a := pkt[0]
	d := binary.BigEndian.Uint32(pkt[4:8])
	q := binary.BigEndian.Uint64(pkt[8:16])
	h := uint64(len(pkt))

	// Numbers of every kind, with widths and flags.
	var line [48]byte
	n := bpf.Sprintf(&line, "%d %d %x|%08X|%-6d|%5d|", int32(d), q, d, uint16(d), a, int8(a))
	h = sum(h, line[:], n)

	// A name out of the packet, and a character.
	var name [8]byte
	copy(name[:7], pkt[16:23])
	for i := range name {
		if name[i] != 0 {
			name[i] = 'a' + name[i]%26
		}
	}
	var out [32]byte
	n = bpf.Sprintf(&out, "<%s>%c%v %3d", &name, 'A'+a%26, uint64(d), a&1)
	h = sum(h, out[:], n)

	// Text that does not fit is cut off, with the zero byte still there.
	var short [8]byte
	n = bpf.Sprintf(&short, "id=%d/%s", q, &name)
	h = sum(h, short[:], n)
	var one [1]byte
	one[0] = 'x'
	n = bpf.Sprintf(&one, "gone")
	h = sum(h, one[:], n)

	// No values at all, and the same format twice.
	n = bpf.Sprintf(&out, "100%% plain")
	h = sum(h, out[:], n)
	n = bpf.Sprintf(&short, "100%% plain")
	h = sum(h, short[:], n)

	return uint32(h) ^ uint32(h>>32) | 2
}
