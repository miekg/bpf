// Package pkt has what programs that look at packets all need: the headers
// of Ethernet, IP and UDP, finding one inside the other, checksums, and
// turning a packet round to send a reply.
//
// It is a library of kernel-side code: go2bpf compiles the functions a
// program calls into that program, as it does with the program's own. They
// are plain Go as well, and run as such in tests.
//
// Fields of more than one byte are as they are in the packet, in network
// byte order; Htons turns a number into that.
package pkt

import (
	"encoding/binary"
	"math/bits"
	"unsafe"
)

// The headers, as they are on the wire.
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

const (
	EthernetLen = 14
	IPv4Len     = 20 // without options
	IPv6Len     = 40
	UDPLen      = 8

	EtherIPv4 = 0x0800
	EtherIPv6 = 0x86dd
	ProtoTCP  = 6
	ProtoUDP  = 17
)

// Htons gives x in network byte order, and back.
func Htons(x uint16) uint16 { return bits.ReverseBytes16(x) }

// FindUDP looks for a UDP datagram in the Ethernet frame p: over IPv4
// without options that is not a fragment, or over IPv6 without extension
// headers. It gives where the UDP header starts and whether it is IPv6, or 0
// if there is no such datagram. After the UDP header there are at least
// more bytes of payload.
func FindUDP(p []byte, more int) (off int, v6 bool) {
	if len(p) < EthernetLen+IPv4Len+UDPLen+more {
		return 0, false
	}
	switch (*Ethernet)(unsafe.Pointer(&p[0])).Proto {
	case Htons(EtherIPv4):
		ip := (*IPv4)(unsafe.Pointer(&p[EthernetLen]))
		if ip.VerIHL != 0x45 || ip.Proto != ProtoUDP || ip.Frag&Htons(0x3fff) != 0 {
			return 0, false
		}
		return EthernetLen + IPv4Len, false
	case Htons(EtherIPv6):
		if len(p) < EthernetLen+IPv6Len+UDPLen+more {
			return 0, false
		}
		if (*IPv6)(unsafe.Pointer(&p[EthernetLen])).Next != ProtoUDP {
			return 0, false
		}
		return EthernetLen + IPv6Len, true
	}
	return 0, false
}

// Sum adds up the bytes of b as 16 bit numbers in network byte order, which
// is what the checksums of IP, UDP and TCP are made from. It goes eight
// bytes at a time.
func Sum(b []byte) uint32 {
	sum := uint64(0)
	n := len(b) / 8
	for i := range n {
		w := binary.BigEndian.Uint64(b[8*i:])
		sum += w>>48 + w>>32&0xffff + w>>16&0xffff + w&0xffff
	}
	for k := 0; k < 8 && 8*n+k < len(b); k++ { // the last few bytes
		if k&1 == 0 {
			sum += uint64(b[8*n+k]) << 8
		} else {
			sum += uint64(b[8*n+k])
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
// sent, with the UDP header at udp as FindUDP found it. The lengths and the
// checksums are set for it.
func ReplyUDP(p []byte, udp int, v6 bool) {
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
		ip.Check = Htons(Fold(Sum(p[EthernetLen : EthernetLen+IPv4Len])))
	}
	check := Fold(Sum(p[addrs:]) + ProtoUDP + uint32(len(p)-udp))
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
