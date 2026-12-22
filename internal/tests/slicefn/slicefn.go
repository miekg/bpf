// Package slicefn exercises package slices of the standard library. The
// test runs Run both in the kernel and as plain Go and compares the results
// and what is left of the packet, panics included.
package slicefn

import (
	"encoding/binary"
	"slices"

	"github.com/miekg/bpf"
)

var table = [8]uint32{3, 1, 4, 1, 5, 9, 2, 6}

func mix(h, v uint64) uint64 {
	h ^= v
	h *= 0x100000001b3
	return h
}

func b2u(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	if len(pkt) < 64 {
		return 1
	}
	a, c := int(pkt[0]), int(pkt[1])
	h := uint64(len(pkt))

	// Bytes of the packet.
	p := pkt[8 : 8+a&15]
	h = mix(h, uint64(slices.Index(p, pkt[2])))
	h = mix(h, b2u(slices.Contains(p, 0))|b2u(slices.Contains(pkt[8:24], pkt[3]))<<1)
	h = mix(h, b2u(slices.Equal(p, pkt[24:24+c&15]))|b2u(slices.Equal(pkt[8:12], pkt[24:28]))<<1)
	h = mix(h, b2u(slices.Equal(p, nil))|b2u(slices.Equal(pkt[32:40], pkt[32:40]))<<1)

	// Arrays of wider numbers, signed and not.
	var w [6]uint16
	var d [5]int32
	var q [4]uint64
	var s [4]int64
	var t [7]int8
	for i := range w {
		w[i] = binary.BigEndian.Uint16(pkt[8+2*i:])
	}
	for i := range d {
		d[i] = int32(binary.BigEndian.Uint32(pkt[20+4*i:]))
	}
	for i := range q {
		q[i] = binary.BigEndian.Uint64(pkt[24+8*i:])
		s[i] = int64(q[i])
	}
	for i := range t {
		t[i] = int8(pkt[40+i])
	}
	h = mix(h, uint64(slices.Index(w[:], w[a&7%6]))<<8|uint64(slices.Index(w[:], 7)))
	h = mix(h, uint64(slices.Index(d[1:], d[c&3]))<<8|b2u(slices.Contains(d[:c&3], d[0])))
	h = mix(h, uint64(slices.Index(q[:], q[3]))<<8|uint64(slices.Index(s[:], -1)))
	h = mix(h, uint64(slices.Index(t[:], int8(pkt[4])))<<8|uint64(slices.Index(table[:], uint32(a&15))))
	h = mix(h, b2u(slices.Equal(w[:3], w[3:]))|b2u(slices.Equal(q[:2], q[2:]))<<1|b2u(slices.Equal(d[:a&3], d[1:1+c&3]))<<2)

	// The smallest and the largest. Of nothing they panic.
	h = mix(h, uint64(slices.Min(w[:]))<<16|uint64(slices.Max(w[:])))
	h = mix(h, uint64(uint32(slices.Min(d[:])))<<32|uint64(uint32(slices.Max(d[:]))))
	h = mix(h, slices.Min(q[:])^slices.Max(q[:])<<1)
	h = mix(h, uint64(slices.Min(s[:]))^uint64(slices.Max(s[:]))<<1)
	h = mix(h, uint64(uint8(slices.Min(t[:])))<<8|uint64(uint8(slices.Max(t[:]))))
	h = mix(h, uint64(slices.Max(table[:]))<<8|uint64(slices.Min(pkt[48:56])))
	h = mix(h, uint64(slices.Max(p))<<8|uint64(slices.Min(d[c&7%5:]))) // p can be empty

	// The other way round, in place: the packet too.
	slices.Reverse(w[:])
	slices.Reverse(d[1:])
	slices.Reverse(q[:a&3])
	slices.Reverse(t[:])
	slices.Reverse(pkt[56 : 56+c&7])
	for _, x := range w {
		h = mix(h, uint64(x))
	}
	for _, x := range d {
		h = mix(h, uint64(uint32(x)))
	}
	for _, x := range q {
		h = mix(h, x)
	}
	for _, x := range t {
		h = mix(h, uint64(uint8(x)))
	}
	// In order, and looked up: where a number is, or where it would be.
	slices.Sort(w[:])
	slices.Sort(d[:])
	slices.Sort(q[:a&3])
	slices.Sort(s[:])
	slices.Sort(t[1:])
	slices.Sort(pkt[48:56])
	for _, x := range w {
		h = mix(h, uint64(x))
	}
	for _, x := range d {
		h = mix(h, uint64(uint32(x)))
	}
	for _, x := range s {
		h = mix(h, uint64(x))
	}
	for _, x := range t {
		h = mix(h, uint64(uint8(x)))
	}
	h = mix(h, q[0]^q[1]<<1^q[2]<<2^q[3]<<3)
	at, there := slices.BinarySearch(w[:], w[c&7%6])
	h = mix(h, uint64(at)<<1|b2u(there))
	at, there = slices.BinarySearch(w[:], uint16(c)<<8)
	h = mix(h, uint64(at)<<1|b2u(there))
	at, there = slices.BinarySearch(d[:], int32(int8(pkt[5])))
	h = mix(h, uint64(at)<<1|b2u(there))
	at, there = slices.BinarySearch(s[:], s[a&3])
	h = mix(h, uint64(at)<<1|b2u(there))
	at, there = slices.BinarySearch(s[:], -1)
	h = mix(h, uint64(at)<<1|b2u(there))
	at, there = slices.BinarySearch(pkt[48:56], pkt[6])
	h = mix(h, uint64(at)<<1|b2u(there))
	if at < 8 {
		h = mix(h, uint64(pkt[48+at])) // the place is one in the slice
	}

	var none []uint16
	slices.Reverse(none)
	slices.Sort(none)
	at, there = slices.BinarySearch(none, 3)
	h = mix(h, uint64(at)<<1|b2u(there))
	h = mix(h, uint64(slices.Index(none, 3))|b2u(slices.Equal(none, w[:0]))<<8)

	return uint32(h) ^ uint32(h>>32) | 2
}
