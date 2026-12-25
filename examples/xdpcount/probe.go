//go:build bpf

package main

import (
	"sync/atomic"

	"github.com/miekg/bpf"
)

var packets = make(map[Proto]*Counter, 256)

//bpf:xdp
func count(ctx *bpf.XDP) int {
	p := ctx.Packet()
	size := uint64(len(p))
	key := Proto{EtherType: p.EtherType()}
	if key.EtherType == 0 {
		return bpf.XDPPass // not even an Ethernet header
	}
	if ip, ok := p.IPv4(); ok {
		key.IPProto = ip.Proto
	}

	c := packets[key]
	if c == nil {
		packets[key] = &Counter{Packets: 1, Bytes: size}
		return bpf.XDPPass
	}
	atomic.AddUint64(&c.Packets, 1)
	atomic.AddUint64(&c.Bytes, size)
	return bpf.XDPPass
}
