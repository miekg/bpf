//go:build bpf

package main

import (
	"net/netip"
	"sync/atomic"

	"github.com/miekg/bpf"
)

// talkers has what every source address has sent, IPv4 and IPv6 alike: a
// netip.Addr is the key.
var talkers = make(map[netip.Addr]*Counter, 16384)

// ignore is a network that is not counted. Userland sets it; as long as it
// does not, it is the Prefix that contains nothing.
var ignore netip.Prefix

//bpf:xdp
func count(ctx *bpf.XDP) int {
	p := ctx.Packet()
	src := p.Src() // the Addr that is none if it is not IP
	if !src.IsValid() || ignore.Contains(src) {
		return bpf.XDPPass
	}
	c := talkers[src]
	if c == nil {
		talkers[src] = &Counter{Packets: 1, Bytes: uint64(len(p))}
		return bpf.XDPPass
	}
	atomic.AddUint64(&c.Packets, 1)
	atomic.AddUint64(&c.Bytes, uint64(len(p)))
	return bpf.XDPPass
}
