// Package loops exercises range loops, which are compiled to the kernel's
// number iterator: the verifier does not follow them round by round. The
// test runs Run both in the kernel and as plain Go and compares the results,
// panics included.
package loops

import (
	"encoding/binary"

	"github.com/miekg/bpf/bpf"
)

var (
	table [256]uint32
	Many  uint64 // set by the test: the bound of a long loop
)

func mix(h, v uint64) uint64 {
	h ^= v
	h *= 0x100000001b3
	return h
}

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	if len(pkt) < 64 {
		return 1
	}
	a, b, c := int(pkt[0]), int(pkt[1]&63), int(pkt[2])
	h := uint64(14695981039346656037)
	h = counts(h, a, b)
	h = exits(h, pkt, a, b, c)
	h = nested(h, a&15, b&15)
	h = overSlices(h, pkt, b)
	h = typed(h, pkt[3], int8(pkt[4]), uint16(a)<<4)
	h = mix(h, uint64(find(pkt[8:40], pkt[5])))
	h = mix(h, long())
	return uint32(h) ^ uint32(h>>32) | 1
}

// counts are loops over integers: none, one, and many rounds.
func counts(h uint64, a, b int) uint64 {
	n := 0
	for range a {
		n++
	}
	h = mix(h, uint64(n))
	for i := range a * 100 {
		h += uint64(i)
	}
	for i := range b - 32 { // negative half of the time: no rounds
		h = mix(h, uint64(i))
	}
	for i := range 1000 { // a constant, too large to leave alone
		h += uint64(i * i)
	}
	for i := range 4 { // a small constant: an ordinary loop
		h = mix(h, uint64(i))
	}
	return h
}

// exits leaves loops in every way there is.
func exits(h uint64, pkt []byte, a, b, c int) uint64 {
	for i := range a {
		if i == b {
			break
		}
		if i&1 == 0 {
			continue
		}
		h = mix(h, uint64(i))
	}
	h = mix(h, uint64(first(a, b)))
	h = mix(h, uint64(first(b, a)))

	// A panic in a loop: the index is past the table when c > 250.
	if c&1 == 0 {
		for i := range a & 7 {
			h = mix(h, uint64(table[c+i]))
			table[c+i]++
		}
	}
outer:
	for i := range a & 15 {
		for j := range b & 15 {
			if i*j > c {
				break outer
			}
			if j > i {
				continue outer
			}
			h = mix(h, uint64(i<<8|j))
		}
	}
	return h
}

// first returns from inside a loop.
func first(n, want int) int {
	for i := range n {
		if i*3 >= want {
			return i
		}
	}
	return -1
}

func nested(h uint64, a, b int) uint64 {
	for i := range a {
		for j := range b {
			for k := range 40 {
				h += uint64(i*j + k)
			}
		}
		h = mix(h, uint64(i))
	}
	return h
}

// overSlices ranges over the packet, an array and a part of one.
func overSlices(h uint64, pkt []byte, b int) uint64 {
	for i, v := range pkt[8:40] {
		h = mix(h, uint64(i)<<8|uint64(v))
	}
	for _, v := range pkt[8 : 8+b] { // a length from the packet
		h += uint64(v)
	}
	var buf [48]byte
	for i := range buf {
		buf[i] = pkt[8+i] ^ byte(i)
	}
	for i, v := range buf[b&31:] {
		h = mix(h, uint64(i)^uint64(v))
	}
	for i := range len(buf) / 8 {
		h = mix(h, binary.LittleEndian.Uint64(buf[8*i:]))
	}
	return h
}

// typed loops have counters that are not int.
func typed(h uint64, n uint8, m int8, w uint16) uint64 {
	for i := range n {
		h = mix(h, uint64(i))
	}
	for i := range m { // no rounds when negative
		h += uint64(i)
	}
	for i := range w {
		h += uint64(i)
	}
	return h
}

// find returns the index of c in b, with a loop that returns from its body.
func find(b []byte, c byte) int {
	for i, v := range b {
		if v == c {
			return i
		}
	}
	return len(b)
}

// long makes as many rounds as the test says, which can be more than the
// kernel allows one loop: that is a panic.
func long() uint64 {
	sum := uint64(0)
	for i := range Many {
		sum += i
	}
	return sum
}
