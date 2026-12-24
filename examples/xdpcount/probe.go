//go:build bpf

package main

import (
	"sync/atomic"
	"unsafe"

	"github.com/miekg/bpf"
	"github.com/miekg/bpf/klib/pkt"
)

var packets = make(map[Proto]*Counter, 256)

//bpf:xdp
func count(ctx *bpf.XDP) int {
	p := ctx.Packet()
	size := uint64(len(p))
	if len(p) < pkt.EthernetLen {
		return bpf.XDPPass
	}

	// The headers are structs of package pkt, laid over the packet.
	eth := (*pkt.Ethernet)(unsafe.Pointer(&p[0]))
	key := Proto{EtherType: pkt.Htons(eth.Proto)}
	if key.EtherType == pkt.EtherIPv4 && len(p) >= pkt.EthernetLen+pkt.IPv4Len {
		key.IPProto = (*pkt.IPv4)(unsafe.Pointer(&p[pkt.EthernetLen])).Proto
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
