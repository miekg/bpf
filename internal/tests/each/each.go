// Package each goes through the entries of maps in the kernel, with range.
// The test fills the maps the same way for the kernel and for plain Go, runs
// Run in both and compares the results and what is left in the maps. A map
// has no order, so everything Run works out is the same in any order.
package each

import "github.com/miekg/bpf/bpf"

type Stat struct {
	Hits uint64
	Seen uint64
}

type Pair struct {
	A, B uint16
}

var (
	Counts = make(map[uint32]uint64, 64) // values are all different
	Stats  = make(map[uint32]*Stat, 64)
	Pairs  = make(map[Pair]uint32, 64)

	//bpf:array
	Slots = make(map[uint32]uint64, 8)

	Other = make(map[uint32]uint32, 64) // only the program touches it

	table [16]uint32
	Runs  uint64
	Noted uint64 // deferred calls made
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
	a, b, c := uint64(pkt[0]), uint32(pkt[1]), int(pkt[2])
	Runs++
	h := uint64(14695981039346656037)
	h = mix(h, totals(a))
	h = mix(h, uint64(find(uint64(b)*3)))
	h = mix(h, uint64(first(b)))
	h = mix(h, withPacket(pkt, c))
	h = mix(h, inLoops(c))
	h = mix(h, pairs(uint16(b)))
	h = mix(h, slots())
	h = mix(h, touch(b, c))
	h = mix(h, others(b))
	return uint32(h) ^ uint32(h>>32) | 1
}

// totals keeps several variables going through one loop, and reads one
// from outside it.
func totals(limit uint64) uint64 {
	var sum, n, above, largest uint64
	var at uint32
	for k, v := range Counts {
		sum += v
		n++
		if v > limit {
			above++
		}
		if v > largest {
			largest, at = v, k
		}
	}
	keys := uint64(0)
	for k := range Counts {
		keys += uint64(k)
	}
	entries := 0
	for range Counts {
		entries++
	}
	return mix(mix(mix(mix(mix(sum, n), above), largest), uint64(at)), keys+uint64(entries)<<32)
}

// find returns from the body.
func find(want uint64) uint32 {
	for k, v := range Counts {
		if v == want {
			return k
		}
	}
	return 0xffff
}

// first leaves the body with break, and with continue.
func first(want uint32) uint32 {
	found, odd := uint32(0), uint32(0)
	for k := range Counts {
		if k&1 == 1 {
			odd++
			continue
		}
		if k == want&^1 {
			found = k + 1
			break
		}
	}
	if found != 0 {
		return found
	}
	return odd << 16
}

func square(v uint32) uint32 { return table[v&31] * v } // panics when v&31 > 15

// withPacket reads the packet and an array in the body, calls a function
// there, and panics there: when c is odd, for the entry with a key above 15.
func withPacket(pkt []byte, c int) uint64 {
	var seen [8]uint32
	h := uint64(0)
	for k, v := range Counts {
		seen[k&7]++
		h += uint64(pkt[8+k&31]) * v
		if c&1 == 1 {
			h += uint64(square(k))
		}
		for i := range int(k & 3) { // a loop in the body
			h += uint64(i) * v
		}
	}
	for i, n := range seen {
		h = mix(h, uint64(i)<<32|uint64(n))
	}
	return h
}

// inLoops has the loop over the map inside other loops, and leaves those
// from the body. A round that is left early adds nothing: how far the loop
// over the map had come depends on the order of the map.
func inLoops(c int) uint64 {
	h := uint64(0)
outer:
	for i := range c & 7 {
		t := uint64(0)
		for k, v := range Counts {
			if i <= 4 && int(k) == i {
				continue outer
			}
			if i > 4 && int(k) == 3*i {
				break outer
			}
			t += v ^ uint64(i)
		}
		h = mix(h, t+uint64(i))
	}
	return h
}

// pairs goes through a map with a struct as its key.
func pairs(min uint16) uint64 {
	h := uint64(0)
	for p, v := range Pairs {
		if p.A >= min {
			h += uint64(p.A)<<16 | uint64(p.B) ^ uint64(v)
		}
	}
	return h
}

// slots goes through an array map: all of its slots.
func slots() uint64 {
	h := uint64(0)
	for i, v := range Slots {
		h += uint64(i+1) * v
	}
	return h
}

// touch changes entries through the pointer the loop hands out, and deletes
// some.
func touch(b uint32, c int) uint64 {
	hits := uint64(0)
	for k, s := range Stats {
		s.Seen++
		hits += s.Hits
		if c&3 == 3 && k == b&15 {
			delete(Stats, k)
		}
	}
	return hits
}

func bump(tally []uint32, k uint32) { tally[k&7]++ }

func sumStats() (hits, seen uint64) {
	for _, s := range Stats {
		hits += s.Hits
		seen += s.Seen
	}
	return
}

func note() { Noted++ }

// others does in the body what else a program does: it updates and looks up
// another map, passes a slice that was made before the loop, calls a
// function that goes through a map itself, and has a deferred call waiting.
func others(b uint32) uint64 {
	defer note()
	var tally [8]uint32
	t := tally[:]
	for k, v := range Counts {
		Other[k] += uint32(v)
		bump(t, k)
	}
	h := uint64(0)
	for k := range Counts {
		if o, ok := Other[k^1]; ok {
			h += uint64(o)
		}
		if k == b&31 {
			hits, seen := sumStats()
			h += hits ^ seen<<20
		}
	}
	for i, n := range tally {
		h += uint64(n) << (4 * i)
	}
	return h
}
