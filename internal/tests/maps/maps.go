// Package maps exercises maps and channels. The test runs Run in the kernel
// and as plain Go, then compares the kernel maps with the Go maps.
package maps

import (
	"sync/atomic"

	"github.com/miekg/bpf/bpf"
)

type Flow struct {
	Proto uint8
	Port  uint16
}

type Stats struct {
	Packets uint64
	Bytes   uint64
	Last    uint8
}

type Event struct {
	Seq   uint32
	First uint8
	Flow  Flow
}

var (
	Counts  = make(map[uint8]uint32, 256) // scalar key and value
	ByFlow  = make(map[Flow]*Stats, 1024) // struct key, value updated in place
	Totals  = make(map[uint32]Stats, 16)  // struct stored by value
	Seen    = make(map[uint16]bool)       // set
	Events  = make(chan Event, 170)       // ring buffer: 170 records fill its 4096 bytes
	Dropped = make(map[uint32]uint64, 1)

	//bpf:lru
	Recent = make(map[uint8]uint8, 8)
	// One value per CPU in the kernel; as plain Go, an ordinary map.
	//
	//bpf:percpu
	PerProto = make(map[uint8]uint64, 16)

	//bpf:percpu
	PerFlow = make(map[Flow]*Stats, 1024)
)

// Package-level variables live in memory shared with userland.
var (
	Packets uint64            // counted atomically
	Sum     uint32            // plain read-modify-write
	Limit   uint8     = 7     // initialised; userland changes it mid-test
	Over    int32     = -1000 // signed, initialised
	Hist    [4]uint16         // array with a run-time index
	Last    Flow              // struct
	Hits    struct{ A, B uint32 }

	Stored, Swapped, Cas uint32
	CasHits              uint64
	Typed                atomic.Int32 // an atomic type instead of functions

	Mask     uint32 = 0xffff // bits are cleared and set atomically
	Flags    uint64
	Fresh    uint32
	SeenBits atomic.Uint64
)

//bpf:xdp
func Run(ctx *bpf.XDP) int {
	pkt := ctx.Packet()
	first, proto := pkt[0], pkt[1]
	port := uint16(pkt[2])<<8 | uint16(pkt[3])

	// sync/atomic on package-level variables.
	n := atomic.AddUint64(&Packets, 1) // the new value
	if atomic.LoadUint64(&Packets) != n {
		Over -= 100
	}
	atomic.StoreUint32(&Stored, uint32(first)*3)
	old := atomic.SwapUint32(&Swapped, uint32(proto))
	if atomic.CompareAndSwapUint32(&Cas, old, uint32(first)) {
		CasHits++
	}
	if Typed.Add(int32(first)-100) < -500 {
		Typed.Store(Typed.Load() / 2)
	}
	// And and Or give the value from before.
	bit := uint32(1) << (first & 31)
	if atomic.AndUint32(&Mask, ^bit)&bit != 0 {
		Fresh++
	}
	atomic.OrUint32(&Mask, uint32(proto)<<20)
	if was := atomic.OrUint64(&Flags, uint64(bit)<<32|uint64(proto)); was&uint64(proto) == 0 {
		Fresh += 100
	}
	atomic.AndUint64(&Flags, ^uint64(first&1))
	if SeenBits.Or(uint64(port)<<40)>>40 == uint64(port) {
		SeenBits.And(^(uint64(first) << 40))
	}
	Sum += uint32(first) * 3
	if first > Limit {
		Over++
		Hits.B += uint32(proto)
	}
	Hist[proto&3]++
	Last = Flow{Proto: proto, Port: port}
	Hits.A++

	// m[k]++ on a missing key starts from zero, as in Go.
	Counts[first]++

	// v, ok := m[k] and delete.
	if n, ok := Counts[first+1]; ok && n > 2 {
		delete(Counts, first+1)
	}

	// map[K]*V: the lookup returns a pointer into the map, nil if missing.
	key := Flow{Proto: proto, Port: port}
	st := ByFlow[key]
	if st == nil {
		ByFlow[key] = &Stats{Packets: 1, Bytes: uint64(first), Last: first}
	} else {
		atomic.AddUint64(&st.Packets, 1)
		st.Bytes += uint64(first)
		st.Last = first
	}

	// Struct values are copied out and back.
	t := Totals[uint32(proto&3)]
	t.Packets++
	t.Bytes += uint64(port)
	Totals[uint32(proto&3)] = t

	if !Seen[port] {
		Seen[port] = true
		ev := Event{Seq: Counts[first], First: first, Flow: key}
		select {
		case Events <- ev:
		default:
			Dropped[0]++
		}
	}
	Recent[first&3] = proto

	// Per-CPU maps: plain increments are safe, each CPU has its own value.
	PerProto[proto] += uint64(first)
	if ps := PerFlow[key]; ps != nil {
		ps.Packets++
		ps.Last = first
	} else {
		PerFlow[key] = &Stats{Packets: 1, Last: first}
	}
	return bpf.XDPPass
}
