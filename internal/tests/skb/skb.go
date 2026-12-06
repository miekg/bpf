// Package skb holds a TC program and a cgroup socket-buffer program. Both
// get a *bpf.SKB; the test runs them in the kernel and as plain Go.
package skb

import (
	"math/bits"
	"unsafe"

	"github.com/miekg/bpf/bpf"
)

type ethhdr struct {
	dst, src [6]byte
	proto    uint16
}

type iphdr struct {
	verIHL, tos  uint8
	totLen, id   uint16
	frag         uint16
	ttl, proto   uint8
	csum         uint16
	saddr, daddr [4]byte
}

var (
	ByProto  = make(map[uint8]uint64, 256) // TC: packets per IP protocol
	Bytes    uint64
	Egressed = make(map[uint8]uint64, 256) // cgroup: packets per IP protocol
)

// Ingress sees the packet from the Ethernet header on.
//
//bpf:tc ingress
func Ingress(ctx *bpf.SKB) int {
	pkt := ctx.Packet()
	eth := (*ethhdr)(unsafe.Pointer(&pkt[0]))
	if bits.ReverseBytes16(eth.proto) != 0x0800 {
		return bpf.TCOk
	}
	ip := (*iphdr)(unsafe.Pointer(&pkt[14]))
	ByProto[ip.proto]++
	Bytes += uint64(ctx.Len)
	ctx.Mark = uint32(ip.proto) // a TC program may set the mark
	if ip.tos != 0xfc {
		return bpf.TCOk
	}
	// Packets marked by the test: drop when the TTL runs out, else
	// decrement it in place.
	if ip.ttl <= 1 {
		return bpf.TCShot
	}
	ip.ttl--
	return bpf.TCOk
}

// Egress sees the packet from the IP header on, and may only look.
//
//bpf:cgroup_skb egress
func Egress(ctx *bpf.SKB) int {
	pkt := ctx.Packet()
	ip := (*iphdr)(unsafe.Pointer(&pkt[0]))
	Egressed[ip.proto]++
	if ip.tos == 0xfc && ip.ttl == 0 {
		return bpf.CgroupDeny
	}
	return bpf.CgroupAllow
}
