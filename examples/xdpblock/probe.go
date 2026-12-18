//go:build bpf

package main

import (
	"encoding/binary"

	"github.com/miekg/bpf/bpf"
)

var (
	// The sources to drop, and how many packets of each were. Userland
	// fills it.
	blocked = make(map[Addr]uint64, 1<<20)

	// The same addresses as a bloom filter: a set that says "certainly
	// not in it" or "probably in it", and is small enough to stay in the
	// CPU's cache where a table of a million addresses is not. Most
	// packets are from sources that are not blocked, and are answered
	// from here.
	//
	//bpf:bloom
	maybe = make(map[Addr]struct{}, 1<<20)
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
	pkt := ctx.Packet()
	if len(pkt) < 14 {
		return bpf.XDPPass
	}
	var stage uint32
	switch binary.BigEndian.Uint16(pkt[12:14]) {
	case 0x0800:
		stage = v4
	case 0x86dd:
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
	pkt := ctx.Packet()
	if len(pkt) < 14+20 {
		return bpf.XDPPass
	}
	var src Addr
	src[10], src[11] = 0xff, 0xff
	copy(src[12:], pkt[14+12:14+16])
	return verdict(src)
}

//bpf:xdp
func ipv6(ctx *bpf.XDP) int {
	pkt := ctx.Packet()
	if len(pkt) < 14+40 {
		return bpf.XDPPass
	}
	var src Addr
	copy(src[:], pkt[14+8:14+24])
	return verdict(src)
}

func verdict(src Addr) int {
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
