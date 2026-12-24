//go:build bpf

package main

import (
	"net/netip"
	"sync/atomic"
	"unsafe"

	"github.com/miekg/bpf"
	"github.com/miekg/bpf/klib/pkt"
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
	src := source(p)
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

// source gives the address the packet comes from, or the Addr that is none
// if it is not IP.
func source(p []byte) netip.Addr {
	if len(p) < pkt.EthernetLen+pkt.IPv4Len {
		return netip.Addr{}
	}
	switch (*pkt.Ethernet)(unsafe.Pointer(&p[0])).Proto {
	case pkt.Htons(pkt.EtherIPv4):
		return netip.AddrFrom4([4]byte(p[26:30]))
	case pkt.Htons(pkt.EtherIPv6):
		if len(p) >= pkt.EthernetLen+pkt.IPv6Len {
			return netip.AddrFrom16([16]byte(p[22:38]))
		}
	}
	return netip.Addr{}
}
