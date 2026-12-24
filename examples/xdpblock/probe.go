//go:build bpf

package main

import (
	"net/netip"
	"unsafe"

	"github.com/miekg/bpf"
	"github.com/miekg/bpf/klib/pkt"
)

var (
	// The sources to drop, and how many packets of each were. Userland
	// fills it. The key is a netip.Addr on both sides, IPv4 or IPv6.
	blocked = make(map[netip.Addr]uint64, 1<<20)

	// The same addresses as a bloom filter: a set that says "certainly
	// not in it" or "probably in it", and is small enough to stay in the
	// CPU's cache where a table of a million addresses is not. Most
	// packets are from sources that are not blocked, and are answered
	// from here.
	//
	//bpf:bloom
	maybe = make(map[netip.Addr]struct{}, 1<<20)
)

const (
	v4 = iota
	v6
)

// The programs that look at each kind of packet. Calling a slot hands the
// packet over to the program in it, which does not come back: a tail call.
// Userland can put another program in a slot while everything runs.
var stages = [2]func(*bpf.XDP) int{v4: ipv4, v6: ipv6}

//bpf:xdp
func entry(ctx *bpf.XDP) int {
	p := ctx.Packet()
	if len(p) < pkt.EthernetLen {
		return bpf.XDPPass
	}
	var stage uint32
	switch (*pkt.Ethernet)(unsafe.Pointer(&p[0])).Proto {
	case pkt.Htons(pkt.EtherIPv4):
		stage = v4
	case pkt.Htons(pkt.EtherIPv6):
		stage = v6
	default:
		return bpf.XDPPass
	}
	if next := stages[stage]; next != nil {
		return next(ctx)
	}
	return bpf.XDPPass // nothing in that slot
}

//bpf:xdp
func ipv4(ctx *bpf.XDP) int {
	p := ctx.Packet()
	if len(p) < pkt.EthernetLen+pkt.IPv4Len {
		return bpf.XDPPass
	}
	ip := (*pkt.IPv4)(unsafe.Pointer(&p[pkt.EthernetLen]))
	return verdict(netip.AddrFrom4(ip.Src))
}

//bpf:xdp
func ipv6(ctx *bpf.XDP) int {
	p := ctx.Packet()
	if len(p) < pkt.EthernetLen+pkt.IPv6Len {
		return bpf.XDPPass
	}
	ip := (*pkt.IPv6)(unsafe.Pointer(&p[pkt.EthernetLen]))
	return verdict(netip.AddrFrom16(ip.Src))
}

func verdict(src netip.Addr) int {
	if _, ok := maybe[src]; !ok {
		return bpf.XDPPass
	}
	// Probably blocked: now look.
	n, ok := blocked[src]
	if !ok {
		return bpf.XDPPass
	}
	blocked[src] = n + 1
	return bpf.XDPDrop
}
