// Package maptypes exercises the map kinds chosen with //bpf: directives.
package maptypes

import "github.com/miekg/bpf/bpf"

// Prefix is the key of an LPM trie: a prefix length in bits and an address.
type Prefix struct {
	Bits uint32
	Addr [4]byte
}

var (
	// A fixed table of slots, indexed like an array.
	//
	//bpf:array
	Sizes = make(map[uint32]uint64, 8)

	// The same with a value per CPU.
	//
	//bpf:array
	//bpf:percpu
	Hits = make(map[uint32]uint32, 4)

	// Longest prefix match; userland fills it in.
	//
	//bpf:lpm
	Routes = make(map[Prefix]uint32, 64)

	Misses uint64
)

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	Sizes[uint32(pkt[0]&7)] += uint64(pkt[1])
	Hits[uint32(pkt[0]&3)]++

	// Look the packet's address up with the full length; the trie finds
	// the longest prefix that covers it.
	key := Prefix{Bits: 32, Addr: [4]byte{pkt[2], pkt[3], pkt[4], pkt[5]}}
	hop, ok := Routes[key]
	if !ok {
		Misses++
		return 0
	}
	return hop
}
