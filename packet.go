package bpf

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
	"unsafe"
)

// This file is the part of package bpf that is kernel-side code written in
// Go: go2bpf compiles the functions here that a program calls into that
// program, as it does with the program's own. They are plain Go as well,
// and run as such in tests.

// Packet is the bytes of a packet, as the Packet method of a context gives
// them. It is a slice of bytes and is indexed, cut and passed on like one;
// its methods find the headers in it.
//
// The methods take the packet to be an Ethernet frame, which is what an XDP
// or TC program sees. Indexing compiles to a check against the end of the
// packet; an index that is out of range ends the program with result 0,
// where plain Go would panic.
type Packet []byte

// The headers, as they are on the wire. Fields of more than one byte are
// as they are in the packet, in network byte order; Htons turns a number
// into that.
type (
	Ethernet struct {
		Dst, Src [6]byte
		Proto    uint16
	}
	IPv4 struct {
		VerIHL, TOS      uint8
		TotLen, ID, Frag uint16
		TTL, Proto       uint8
		Check            uint16
		Src, Dst         [4]byte
	}
	IPv6 struct {
		Flow       uint32 // version, traffic class, flow label
		PayloadLen uint16
		Next, Hops uint8
		Src, Dst   [16]byte
	}
	UDP struct {
		Sport, Dport, Length, Check uint16
	}
)

// The lengths of the headers.
const (
	EthernetLen = 14
	IPv4Len     = 20 // without options
	IPv6Len     = 40
	UDPLen      = 8
)

// What the methods look for; programs have these from package syscall, as
// ETH_P_IP, ETH_P_IPV6 and IPPROTO_UDP.
const (
	etherIPv4 = 0x0800
	etherIPv6 = 0x86dd
	protoUDP  = 17
)

// Htons gives x in network byte order, and back.
func Htons(x uint16) uint16 { return bits.ReverseBytes16(x) }

// EtherType gives what the Ethernet frame carries, syscall.ETH_P_IP for
// IPv4, or 0 if p is shorter than an Ethernet header.
func (p Packet) EtherType() uint16 {
	if len(p) < EthernetLen {
		return 0
	}
	return bits.ReverseBytes16((*Ethernet)(unsafe.Pointer(&p[0])).Proto)
}

// IPv4 gives a copy of the IPv4 header of the frame, and whether there is
// one. Options, if any, come after it.
func (p Packet) IPv4() (h IPv4, ok bool) {
	if len(p) < EthernetLen+IPv4Len || bits.ReverseBytes16((*Ethernet)(unsafe.Pointer(&p[0])).Proto) != etherIPv4 {
		return h, false
	}
	return *(*IPv4)(unsafe.Pointer(&p[EthernetLen])), true
}

// IPv6 gives a copy of the IPv6 header of the frame, and whether there is
// one.
func (p Packet) IPv6() (h IPv6, ok bool) {
	if len(p) < EthernetLen+IPv6Len || bits.ReverseBytes16((*Ethernet)(unsafe.Pointer(&p[0])).Proto) != etherIPv6 {
		return h, false
	}
	return *(*IPv6)(unsafe.Pointer(&p[EthernetLen])), true
}

// Src gives the address the packet comes from, IPv4 or IPv6, or the Addr
// that is none if the frame does not carry IP.
func (p Packet) Src() netip.Addr {
	switch p.EtherType() {
	case etherIPv4:
		if len(p) >= EthernetLen+IPv4Len {
			return netip.AddrFrom4([4]byte(p[26:30]))
		}
	case etherIPv6:
		if len(p) >= EthernetLen+IPv6Len {
			return netip.AddrFrom16([16]byte(p[22:38]))
		}
	}
	return netip.Addr{}
}

// Dst gives the address the packet goes to, like Src.
func (p Packet) Dst() netip.Addr {
	switch p.EtherType() {
	case etherIPv4:
		if len(p) >= EthernetLen+IPv4Len {
			return netip.AddrFrom4([4]byte(p[30:34]))
		}
	case etherIPv6:
		if len(p) >= EthernetLen+IPv6Len {
			return netip.AddrFrom16([16]byte(p[38:54]))
		}
	}
	return netip.Addr{}
}

// UDP looks for a UDP datagram in the frame: over IPv4 without options that
// is not a fragment, or over IPv6 without extension headers. It gives where
// the UDP header starts and whether it is IPv6, or 0 if there is no such
// datagram. After the UDP header there are at least more bytes of payload.
func (p Packet) UDP(more int) (off int, v6 bool) {
	if len(p) < EthernetLen+IPv4Len+UDPLen+more {
		return 0, false
	}
	switch bits.ReverseBytes16((*Ethernet)(unsafe.Pointer(&p[0])).Proto) {
	case etherIPv4:
		ip := (*IPv4)(unsafe.Pointer(&p[EthernetLen]))
		if ip.VerIHL != 0x45 || ip.Proto != protoUDP || bits.ReverseBytes16(ip.Frag)&0x3fff != 0 {
			return 0, false
		}
		return EthernetLen + IPv4Len, false
	case etherIPv6:
		if len(p) < EthernetLen+IPv6Len+UDPLen+more {
			return 0, false
		}
		if (*IPv6)(unsafe.Pointer(&p[EthernetLen])).Next != protoUDP {
			return 0, false
		}
		return EthernetLen + IPv6Len, true
	}
	return 0, false
}

// Sum adds up the bytes of p as 16 bit numbers in network byte order, which
// is what the checksums of IP, UDP and TCP are made from. It goes eight
// bytes at a time. For bytes that are not of a packet: bpf.Packet(b).Sum().
func (p Packet) Sum() uint32 {
	sum := uint64(0)
	n := len(p) / 8
	for i := range n {
		w := binary.BigEndian.Uint64(p[8*i:])
		sum += w>>48 + w>>32&0xffff + w>>16&0xffff + w&0xffff
	}
	for k := 0; k < 8 && 8*n+k < len(p); k++ { // the last few bytes
		if k&1 == 0 {
			sum += uint64(p[8*n+k]) << 8
		} else {
			sum += uint64(p[8*n+k])
		}
	}
	sum = sum&0xffff + sum>>16
	sum = sum&0xffff + sum>>16
	sum = sum&0xffff + sum>>16
	return uint32(sum)
}

// Fold makes a checksum of a sum: the carries are added back in, and the
// bits turned over.
func Fold(sum uint32) uint16 {
	sum = sum&0xffff + sum>>16
	sum = sum&0xffff + sum>>16
	return ^uint16(sum)
}

// ReplyUDP turns the UDP datagram in p round, in place: what it came from
// is where it goes, at every level. p is the whole packet as it is to be
// sent, with the UDP header at udp as UDP found it. The lengths and the
// checksums are set for it.
func (p Packet) ReplyUDP(udp int, v6 bool) {
	if udp < EthernetLen+IPv4Len || udp > EthernetLen+IPv6Len || len(p) < udp+UDPLen {
		return
	}
	u := (*UDP)(unsafe.Pointer(&p[udp]))
	u.Sport, u.Dport = u.Dport, u.Sport
	u.Length = Htons(uint16(len(p) - udp))
	u.Check = 0

	// The addresses are the last thing in an IP header, right in front of
	// UDP: with it they are one run of bytes to add up.
	addrs := udp - 8
	if v6 {
		addrs = udp - 32
		ip := (*IPv6)(unsafe.Pointer(&p[EthernetLen]))
		ip.Src, ip.Dst = ip.Dst, ip.Src
		ip.PayloadLen = u.Length
		ip.Hops = 64
	} else {
		ip := (*IPv4)(unsafe.Pointer(&p[EthernetLen]))
		ip.Src, ip.Dst = ip.Dst, ip.Src
		ip.TotLen = Htons(uint16(len(p) - EthernetLen))
		ip.TTL = 64
		ip.Check = 0
		ip.Check = Htons(Fold(p[EthernetLen : EthernetLen+IPv4Len].Sum()))
	}
	check := Fold(p[addrs:].Sum() + protoUDP + uint32(len(p)-udp))
	if check == 0 {
		check = 0xffff // zero would mean "no checksum"
	}
	u.Check = Htons(check)

	eth := (*Ethernet)(unsafe.Pointer(&p[0]))
	eth.Dst, eth.Src = eth.Src, eth.Dst
}

// Move copies src to the start of dst, which must have the room, eight
// bytes at a time. It is copy for the long runs of bytes that the verifier
// has no patience for one by one.
func Move(dst, src []byte) {
	n := len(src) / 8
	for i := range n {
		binary.LittleEndian.PutUint64(dst[8*i:], binary.LittleEndian.Uint64(src[8*i:]))
	}
	for k := 0; k < 8 && 8*n+k < len(src); k++ { // the last few bytes
		dst[8*n+k] = src[8*n+k]
	}
}
