// Package ips uses net/netip. The test runs Run in the kernel and as plain
// Go, which has the standard library's own, compares the results, and then
// reads the map the kernel filled.
package ips

import (
	"net/netip"

	"github.com/miekg/bpf"
)

// Seen counts packets by address.
var Seen = make(map[netip.Addr]uint32, 4096)

// Last is the address of the last packet, and its port.
var Last netip.AddrPort

// Flow is two addresses and a port.
type Flow struct {
	Src, Dst netip.Addr
	Port     uint16
}

// Flows has a struct with addresses in it as its key.
var Flows = make(map[Flow]uint64, 4096)

func b2i(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}

// addr makes an address of the packet: IPv4, IPv6, or none.
func addr(p []byte) netip.Addr {
	switch p[1] % 5 {
	case 0, 1:
		return netip.AddrFrom4([4]byte(p[4:8]))
	case 2:
		return netip.AddrFrom16([16]byte(p[4:20]))
	case 3:
		// An IPv4 address as IPv6.
		var a [16]byte
		a[10], a[11] = 0xff, 0xff
		copy(a[12:], p[4:8])
		return netip.AddrFrom16(a)
	}
	return netip.Addr{}
}

// network is about prefixes. Values of these types are 24 and 32 bytes, and
// every function that is given one has a copy of it: a function that does
// much with them is better several functions, or the 512 bytes of stack a
// program has are gone.
func network(a, b netip.Addr, bits int) uint32 {
	pfx, err := a.Prefix(bits)
	if err != nil {
		return 0x200000
	}
	m := pfx.Masked().Addr().As16()
	sum := uint32(pfx.Bits()+1) | b2i(pfx.Contains(a))<<8 | b2i(pfx.Contains(b))<<9 | b2i(pfx.IsValid())<<10 | uint32(m[15])<<12
	return sum + b2i(netip.PrefixFrom(b, 8).Overlaps(pfx))<<20
}

func kinds(a netip.Addr) uint32 {
	sum := b2i(a.IsValid()) | b2i(a.Is4())<<1 | b2i(a.Is6())<<2 | b2i(a.Is4In6())<<3 | uint32(a.BitLen())<<4
	sum += b2i(a.IsLoopback())<<12 | b2i(a.IsPrivate())<<13 | b2i(a.IsMulticast())<<14 | b2i(a.IsUnspecified())<<15
	return sum + b2i(a.IsLinkLocalUnicast())<<16 | b2i(a.IsGlobalUnicast())<<17 | b2i(a.IsLinkLocalMulticast())<<18
}

func order(a, b netip.Addr) uint32 {
	return uint32(a.Compare(b)+1) | b2i(a.Less(b))<<2 | b2i(a == b)<<3 | b2i(a.Unmap() == b)<<4
}

func bytesOf(a netip.Addr) uint32 {
	x := a.As16()
	sum := uint32(x[15]) | uint32(x[0])<<8 | uint32(x[11])<<16
	if a.Is4() || a.Is4In6() {
		y := a.As4()
		sum += uint32(y[0])
	}
	return sum
}

func count(a netip.Addr) uint32 {
	Seen[a]++
	return Seen[a]
}

func flow(a, b netip.Addr, port uint16, n uint64) uint32 {
	k := Flow{a, b, port}
	Flows[k] += n
	return uint32(Flows[k])
}

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	p := ctx.Packet()
	if len(p) < 40 {
		return 1
	}
	a := addr(p)
	sum := uint32(p[0]) << 24
	switch p[0] % 8 {
	case 0:
		sum += kinds(a)
	case 1:
		sum += order(a, netip.AddrFrom4([4]byte(p[20:24])))
	case 2:
		sum += bytesOf(a)
	case 3:
		// As4 of an IPv6 address is a panic.
		y := a.As4()
		sum += uint32(y[3])
	case 4:
		sum += network(a, netip.AddrFrom4([4]byte(p[20:24])), int(p[2]&0x3f))
	case 5:
		sum += count(a)
	case 6:
		Last = netip.AddrPortFrom(a, uint16(p[2])<<8|uint16(p[3]))
		sum += uint32(Last.Port()) + b2i(Last.IsValid())<<16
	case 7:
		sum += flow(a, netip.AddrFrom4([4]byte(p[20:24])), uint16(p[2]), uint64(p[3]))
	}
	return sum | 0x100
}
