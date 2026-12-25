// Package klib exercises the part of package bpf that is a library: the
// methods of bpf.Packet, kernel-side code in another package. The test runs
// Run both in the kernel and as plain Go and compares the results and what
// is left of the packet.
package klib

import (
	"syscall"

	"github.com/miekg/bpf"
)

var scratch [64]byte

// plain is given the packet as the slice of bytes it is.
func plain(b []byte) uint32 { return uint32(len(b)) + uint32(b[0]) }

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	p := ctx.Packet()
	udp, v6 := p.UDP(4)
	if udp == 0 {
		r := p[:min(len(p), 40)].Sum()<<8 | 1
		switch p.EtherType() {
		case syscall.ETH_P_IP:
			if ip, ok := p.IPv4(); ok {
				r ^= uint32(ip.Src[3])<<24 | uint32(ip.Proto)<<16 | uint32(bpf.Htons(ip.TotLen))
			}
		case syscall.ETH_P_IPV6:
			if ip, ok := p.IPv6(); ok {
				r ^= uint32(ip.Dst[15])<<24 | uint32(ip.Next)<<16 | uint32(ip.Hops)
			}
		}
		if src, dst := p.Src(), p.Dst(); src.IsValid() && src.Compare(dst) > 0 {
			r ^= 1 << 30
			if src.Is4() {
				a := src.As4()
				r ^= uint32(a[0]) << 12
			}
		}
		// As plain bytes, one of two: a copy, where plain(p) is p itself.
		q := []byte(p[2:])
		if p[0]&1 != 0 {
			q = p[4:]
		}
		r ^= uint32(q[0]) << 20
		return (r ^ plain(p)<<4) &^ 2
	}
	// An echo: the payload goes out and back in through a buffer, and
	// the datagram is sent back where it came from.
	body := p[udp+bpf.UDPLen:]
	n := min(len(body), len(scratch))
	bpf.Move(scratch[:], body[:n])
	scratch[0] ^= 0x20
	bpf.Move(body, scratch[:n])
	p.ReplyUDP(udp, v6)
	r := p[udp:].Sum() ^ uint32(udp)<<16 ^ bpf.Packet(scratch[:8]).Sum()<<4
	if v6 {
		r |= 1 << 31
	}
	return r | 2
}
