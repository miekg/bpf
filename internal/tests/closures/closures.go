// Package closures exercises function literals that use the variables of
// the function around them. The test runs Run in the kernel and as plain Go
// and compares the results, panics included.
package closures

import (
	"strings"

	"github.com/miekg/bpf/bpf"
)

var (
	Counts = make(map[uint32]uint64, 16)
	table  [8]uint32
	Calls  uint64 // deferred literals that ran
)

func mix(h, v uint64) uint64 {
	h ^= v
	h *= 0x100000001b3
	return h
}

//bpf:xdp
func Run(ctx *bpf.XDP) (verdict uint32) {
	pkt := ctx.Packet()
	if len(pkt) < 64 {
		return 1
	}
	a, b, c := uint64(pkt[0]), uint32(pkt[1]), int(pkt[2])
	h := uint64(14695981039346656037)

	// The result is made odd on the way out, whatever return is taken,
	// unless the program panics: then it is 0 as always.
	defer func() {
		Calls++
		verdict |= 1
	}()

	// Reads see the variable as it is when the literal is called, not
	// when it was written.
	scale := a
	scaled := func(x uint64) uint64 { return x*scale + uint64(b) }
	h = mix(h, scaled(3))
	scale += 7
	h = mix(h, scaled(3))

	// Writes: the literal and the function share the variable.
	sum, n := uint64(0), 0
	add := func(x uint64) {
		sum += x
		n++
	}
	for i := range c & 15 {
		add(uint64(i) * a)
	}
	h = mix(h, sum<<8|uint64(n))

	h = mix(h, nested(b))
	h = mix(h, arrays(pkt, b, c))
	h = mix(h, uint64(clamp(b*3, c)))
	h = mix(h, inMap(a))
	if c == 200 {
		return 2 // an early return goes through the deferred literal too
	}
	return uint32(h) ^ uint32(h>>32)
}

// nested has a literal in a literal, both using variables two levels up.
func nested(b uint32) uint64 {
	total := uint64(0)
	outer := func(k uint32) uint64 {
		step := uint64(k) + 1
		inner := func() uint64 {
			total += step
			return total ^ uint64(b)
		}
		return inner() + inner()
	}
	return outer(1) + outer(b&7) + total
}

// arrays: literals that use the packet, an array, a slice of it and a
// string, and one that panics.
func arrays(pkt []byte, b uint32, c int) uint64 {
	var tally [8]uint32
	part := tally[2:6]
	word := "GET"
	if c&1 == 1 {
		word = "bash"
	}
	at := func(i int) uint64 {
		tally[i&7]++
		part[i&3] += 2
		if strings.HasPrefix(string(pkt[8:24]), word) {
			return uint64(len(word))
		}
		return uint64(pkt[8+i&15])
	}
	h := at(c) + at(int(b)) + at(3)
	if c&3 == 2 {
		bad := func() uint32 { return table[b&15] } // panics when b&15 > 7
		h += uint64(bad())
	}
	for i, v := range tally {
		h = mix(h, uint64(i)<<32|uint64(v))
	}
	return h
}

// clamp has a deferred literal that changes the result, and another that
// sees what the first one left.
func clamp(x uint32, c int) (ret uint32) {
	limit := uint32(c)
	defer func() {
		ret += 1 // runs last: after the clamping
	}()
	defer func() {
		if ret > limit {
			ret = limit
		}
	}()
	if x&1 == 0 {
		return x / 2
	}
	return x
}

// inMap uses a literal in the body of a loop over a map.
func inMap(a uint64) uint64 {
	var total, over uint64
	note := func(v uint64) {
		total += v
		if v > a {
			over++
		}
	}
	for _, v := range Counts {
		note(v)
	}
	return total<<8 | over
}
