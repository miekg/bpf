// Package slices exercises slices: of the packet, of arrays on the stack, in
// package-level variables and in map values. The test runs Run both in the
// kernel and as plain Go and compares the results, panics included.
package slices

import (
	"encoding/binary"

	"github.com/miekg/bpf"
)

type record struct {
	n    uint32
	last [12]byte
}

type point struct {
	x, y int32
}

var (
	table = [16]uint32{3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3}
	hist  [8]uint64
	seen  = make(map[uint8]*record, 256)
)

func mix(h, v uint64) uint64 {
	h ^= v
	h *= 0x100000001b3
	return h
}

// sum is called with slices of the packet and of arrays.
func sum(s []byte) uint64 {
	h := uint64(len(s))
	for i, b := range s {
		h = mix(h, uint64(b)^uint64(i)<<8)
	}
	return h
}

func fill(dst []uint16, seed uint16) {
	for i := range dst {
		dst[i] = seed + uint16(i)*3
	}
}

func set(dst []byte, c byte) {
	for i := range dst {
		dst[i] = c
	}
}

type named struct {
	n    uint32
	name [12]byte
}

var keyed = make(map[[16]byte]uint32, 64)

// partly writes a part of an array through a slice, where the verifier
// knows a range for the place and not the place, and then reads all of the
// array: as a copy, as the key of a map, as a struct it is in. The part ends
// inside a word of the stack, which is what the verifier had trouble with
// when the word was stored whole before (see zeroArray).
func partly(h uint64, pkt []byte, a, c int) uint64 {
	// A copy of an array.
	var w [10]uint16
	for i := range w {
		w[i] = uint16(pkt[8+i])
	}
	v := w
	fill(v[:a&7], uint16(c))
	for _, x := range v {
		h = mix(h, uint64(x))
	}

	// An array with a first byte that is set by itself. There are few
	// different keys: the map is as large in the kernel as it is made.
	var key [16]byte
	key[0], key[8] = '/', byte(a)&3
	set(key[1:1+c&3], pkt[20]&1)
	keyed[key]++
	h = mix(h, uint64(keyed[key]))
	k2 := key
	h = mix(h, uint64(k2[1])<<8|uint64(k2[9]))

	// A struct with a number next to an array.
	var r named
	r.n = uint32(a)
	set(r.name[:c&3], pkt[21])
	q := r
	h = mix(h, uint64(q.n)<<8|uint64(q.name[1]))
	q = named{}
	set(q.name[2:2+a&3], pkt[22])
	t := q
	return mix(h, uint64(t.name[3])<<8|uint64(t.n))
}

func index(s []byte, c byte) int {
	for i, b := range s {
		if b == c {
			return i
		}
	}
	return -1
}

// skip returns a slice of the kind it was given.
func skip(s []byte, n int) []byte { return s[n:] }

func span(s []uint32) (lo, hi uint32) {
	lo = ^uint32(0)
	for _, v := range s {
		lo, hi = min(lo, v), max(hi, v)
	}
	return lo, hi
}

// wipe zeroes memory of its caller through a pointer.
func wipe(p *[4]point, a int) {
	p[a&3] = point{1, 2}
	if a&4 != 0 {
		*p = [4]point{}
	}
}

func total(s []uint64) (t uint64) {
	for i := range s {
		t += s[i] * uint64(i+1)
	}
	return t
}

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	if len(pkt) < 64 {
		return 1
	}
	a, b, c := int(pkt[0]&31), int(pkt[1]&63), int(pkt[2])
	h := uint64(14695981039346656037)

	// Each part is a function of its own: together they would need more
	// than the 512 bytes of stack a BPF function has.
	var buf [32]byte
	h = arrays(h, pkt, buf[:], a, b, c)
	h = integers(h, a, c)
	h = partly(h, pkt, a, c)
	h = returned(h, pkt, buf[:], a, b, c)
	h = copies(h, pkt, buf[:], a, c)
	h = others(h, buf[:], a, c)
	return uint32(h) ^ uint32(h>>32) | 1
}

func arrays(h uint64, pkt, buf []byte, a, b, c int) uint64 {
	// An array on the caller's stack, filled from the packet.
	n := copy(buf, pkt[8:40])
	h = mix(h, uint64(n))
	h = mix(h, sum(buf))
	h = mix(h, sum(pkt[8:24]))
	h = mix(h, sum(buf[a:]))
	if c&1 == 0 {
		h = mix(h, sum(buf[a:b])) // panics when a > b or b > 32
	}

	// Walking a slice by cutting off its front.
	for s := buf; len(s) >= 4; s = s[4:] {
		h = mix(h, uint64(binary.BigEndian.Uint32(s)))
		binary.LittleEndian.PutUint16(s[2:], uint16(h))
	}

	// An index that is only known at run time.
	if i := index(buf, pkt[3]); i >= 0 {
		buf[i] ^= 0xff
		h = mix(h, uint64(i))
	}
	rest := buf[a:]
	if len(rest) > 5 {
		rest[len(rest)-1] += rest[5]
		h = mix(h, uint64(rest[len(rest)-1]))
	}

	return h
}

func integers(h uint64, a, c int) uint64 {
	// Slices of other integers.
	var w [10]uint16
	fill(w[2:8], uint16(c))
	fill(w[:a&7], 7)
	for _, x := range w {
		h = mix(h, uint64(x))
	}

	// Package-level arrays.
	lo, hi := span(table[a&15:])
	h = mix(h, uint64(lo)<<32|uint64(hi))
	hs := hist[:]
	hs[c&7] += uint64(a)
	h = mix(h, total(hs))
	h = mix(h, total(hist[c&7:]))

	return h
}

func returned(h uint64, pkt, buf []byte, a, b, c int) uint64 {
	// A function that returns what it was given.
	t := skip(buf, a)
	h = mix(h, uint64(len(t)))
	if len(t) > 0 {
		h = mix(h, uint64(t[0]))
	}
	u := skip(pkt, 20)
	h = mix(h, uint64(u[1])+uint64(len(u))<<8+uint64(len(pkt))<<16)
	v := skip(pkt[4:60], b) // panics when b > 56
	h = mix(h, uint64(len(v)))
	if len(v) > 2 {
		h = mix(h, uint64(v[2]))
	}
	if c == 77 {
		h = mix(h, uint64(pkt[4:8][a])) // panics when a > 3, though the packet is longer
	}

	return h
}

func copies(h uint64, pkt, buf []byte, a, c int) uint64 {
	// copy returns the length of the shorter one.
	var small [5]byte
	m := copy(small[:], buf[a:])
	h = mix(h, uint64(m))
	for _, x := range small {
		h = mix(h, uint64(x))
	}
	h = mix(h, uint64(copy(pkt[40:48], buf)))
	h = mix(h, uint64(copy(buf[1:], buf))) // overlapping, either way round
	h = mix(h, uint64(copy(buf, buf[a:])))
	h = mix(h, uint64(copy(pkt[42:50], pkt[40:48])))
	h = mix(h, sum(buf))

	// A map value.
	key := uint8(c)
	r := seen[key]
	if r == nil {
		seen[key] = &record{}
		if r = seen[key]; r == nil {
			return h
		}
	}
	if c&15 == 9 {
		*r = record{} // start again
	}
	r.n++
	copy(r.last[:], pkt[50:62])
	h = mix(h, sum(r.last[2:])+uint64(r.n))

	return h
}

func others(h uint64, buf []byte, a, c int) uint64 {
	// nil, and make with a constant length.
	var none []byte
	if none == nil {
		h = mix(h, uint64(len(none))+1)
	}
	tmp := make([]uint64, 6)
	for i := range tmp {
		tmp[i] = uint64(table[(a+i)&15])
	}
	h = mix(h, total(tmp))

	// Slices of structs.
	var pts [4]point
	wipe(&pts, a)
	ps := pts[:]
	ps[a&3].x = int32(c)
	ps[1].y--
	for i, p := range ps[1:] {
		h = mix(h, uint64(uint32(p.x))+uint64(uint32(p.y))<<32+uint64(i))
	}
	if c == 250 {
		h = mix(h, uint64(buf[a:][28])) // out of range when a > 3
	}
	return h
}
