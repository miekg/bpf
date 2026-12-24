// Package klib exercises a library: kernel-side code in another package,
// here package pkt. The test runs Run both in the kernel and as plain Go
// and compares the results and what is left of the packet.
package klib

import (
	"github.com/miekg/bpf"
	"github.com/miekg/bpf/klib/pkt"
)

var scratch [64]byte

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	p := ctx.Packet()
	udp, v6 := pkt.FindUDP(p, 4)
	if udp == 0 {
		return uint32(pkt.Sum(p[:min(len(p), 40)]))<<8 | 1
	}
	// An echo: the payload goes out and back in through a buffer, and
	// the datagram is sent back where it came from.
	body := p[udp+pkt.UDPLen:]
	n := min(len(body), len(scratch))
	pkt.Move(scratch[:], body[:n])
	scratch[0] ^= 0x20
	pkt.Move(body, scratch[:n])
	pkt.ReplyUDP(p, udp, v6)
	r := uint32(pkt.Sum(p[udp:])) ^ uint32(udp)<<16
	if v6 {
		r |= 1 << 31
	}
	return r | 2
}
