// Package mutex exercises sync.Mutex in map values, which is the kernel's
// spin lock. The test runs Run both in the kernel and as plain Go and
// compares the results.
package mutex

import (
	"sync"

	"github.com/miekg/bpf"
)

// Stat is a pair of numbers that belong together.
type Stat struct {
	mu      sync.Mutex
	Packets uint64
	Bytes   uint64
}

var (
	Flows = make(map[uint32]*Stat, 64)

	//bpf:array
	Slots = make(map[uint32]*Stat, 4)
)

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	if len(pkt) < 16 {
		return 1
	}
	key := uint32(pkt[0] & 15)
	n := uint64(len(pkt))

	s := Flows[key]
	if s == nil {
		Flows[key] = &Stat{Packets: 1, Bytes: n}
		return 2
	}
	s.mu.Lock()
	s.Packets++
	s.Bytes += n + uint64(pkt[1])
	total := s.Packets ^ s.Bytes<<8
	s.mu.Unlock()

	// A slot of an array is always there in the kernel; as plain Go it
	// has to be put there.
	t := Slots[key&3]
	if t == nil {
		Slots[key&3] = &Stat{}
		t = Slots[key&3]
	}
	if t != nil {
		t.mu.Lock()
		t.Packets += uint64(pkt[2])
		if pkt[3]&1 != 0 {
			t.Bytes = t.Packets * 3
		}
		total ^= t.Bytes<<16 ^ t.Packets
		t.mu.Unlock()
	}
	return uint32(total) | 4
}

// Deferred gives the lock back with a deferred Unlock, which also runs when
// the function panics.
//
//bpf:xdp
func Deferred(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	if len(pkt) < 16 {
		return 1
	}
	s := Flows[uint32(pkt[0]&15)]
	if s == nil {
		return 2
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Packets += uint64(pkt[4])
	if pkt[5]&1 != 0 {
		return uint32(s.Bytes) | 8
	}
	s.Bytes += uint64(pkt[int(pkt[6])]) // panics for a short packet, with the lock held
	return uint32(s.Packets) | 4
}
