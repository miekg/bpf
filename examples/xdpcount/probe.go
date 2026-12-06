//go:build bpf

package main

import (
	"encoding/binary"
	"sync/atomic"

	"github.com/miekg/bpf/bpf"
)

var packets = make(map[Proto]*Counter, 256)

//bpf:xdp
func count(ctx *bpf.XDP) int {
	pkt := ctx.Packet()
	size := uint64(len(pkt))

	key := Proto{EtherType: binary.BigEndian.Uint16(pkt[12:14])}
	if key.EtherType == 0x0800 { // IPv4
		key.IPProto = pkt[23]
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
