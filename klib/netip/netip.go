// Package netip is what a BPF program gets for net/netip: the compiler
// compiles a call of a function or method of that package as a call of the
// one of the same name here.
//
// The types are laid out as the standard library's are, because values go
// from the one to the other as they are, with one difference. A
// net/netip.Addr ends in a pointer, which says whether it is IPv4 or IPv6
// and holds the zone. Here that word is a number: 0 for the Addr that is
// no address, 1 for IPv4, 2 for IPv6. That is what makes an Addr a plain
// value that can be a key in a map; package rt turns the one into the other
// on the way to and from the kernel. There are no zones.
//
// It is not for importing. Just import net/netip.
package netip

import (
	"encoding/binary"
	"errors"
)

const (
	z0 = 0 // not an address
	z4 = 1
	z6 = 2
)

// Addr is an IP address: 128 bits, an IPv4 address as the IPv6 address it
// is mapped to, and which of the two it is.
type Addr struct {
	hi, lo uint64
	z      uint64
}

func AddrFrom4(a [4]byte) Addr {
	return Addr{0, 0xffff_0000_0000 | uint64(a[0])<<24 | uint64(a[1])<<16 | uint64(a[2])<<8 | uint64(a[3]), z4}
}

func AddrFrom16(a [16]byte) Addr {
	return Addr{binary.BigEndian.Uint64(a[:8]), binary.BigEndian.Uint64(a[8:]), z6}
}

func IPv4Unspecified() Addr       { return Addr{0, 0xffff_0000_0000, z4} }
func IPv6Unspecified() Addr       { return Addr{0, 0, z6} }
func IPv6Loopback() Addr          { return Addr{0, 1, z6} }
func IPv6LinkLocalAllNodes() Addr { return Addr{0xff02 << 48, 1, z6} }

func (ip Addr) IsValid() bool { return ip.z != z0 }
func (ip Addr) Is4() bool     { return ip.z == z4 }
func (ip Addr) Is6() bool     { return ip.z == z6 }

func (ip Addr) BitLen() int { return bitLen(ip.z) }

func bitLen(z uint64) int {
	switch z {
	case z0:
		return 0
	case z4:
		return 32
	}
	return 128
}

// Is4In6 reports whether ip is an IPv6 address that an IPv4 address is
// mapped to.
func (ip Addr) Is4In6() bool { return ip.z == z6 && ip.hi == 0 && ip.lo>>32 == 0xffff }

func (ip Addr) Unmap() Addr {
	if ip.z == z6 && ip.hi == 0 && ip.lo>>32 == 0xffff {
		ip.z = z4
	}
	return ip
}

// As4 gives the four bytes of an IPv4 address. Anything else is a panic.
func (ip Addr) As4() (a [4]byte) {
	if !is4(&ip) {
		panic("As4 called on IPv6 address or the zero Addr")
	}
	binary.BigEndian.PutUint32(a[:], uint32(ip.lo))
	return a
}

func (ip Addr) As16() (a [16]byte) {
	binary.BigEndian.PutUint64(a[:8], ip.hi)
	binary.BigEndian.PutUint64(a[8:], ip.lo)
	return a
}

func (ip Addr) Compare(ip2 Addr) int {
	switch f1, f2 := bitLen(ip.z), bitLen(ip2.z); {
	case f1 < f2:
		return -1
	case f1 > f2:
		return 1
	case ip.hi < ip2.hi:
		return -1
	case ip.hi > ip2.hi:
		return 1
	case ip.lo < ip2.lo:
		return -1
	case ip.lo > ip2.lo:
		return 1
	}
	return 0
}

func (ip Addr) Less(ip2 Addr) bool {
	f1, f2 := bitLen(ip.z), bitLen(ip2.z)
	return f1 < f2 || f1 == f2 && (ip.hi < ip2.hi || ip.hi == ip2.hi && ip.lo < ip2.lo)
}

// What follows asks about an address through a pointer to it. A function
// that is given an Addr has a copy of its 24 bytes, and a few of those on
// top of each other is the stack of a BPF program gone; a pointer is 8.

// is4 reports whether ip is an IPv4 address, also one mapped to IPv6:
// these questions are answered for the address it stands for.
func is4(ip *Addr) bool {
	return ip.z == z4 || ip.z == z6 && ip.hi == 0 && ip.lo>>32 == 0xffff
}

// v4 gives byte i of the IPv4 address in ip.
func v4(ip *Addr, i uint) uint8 { return uint8(ip.lo >> ((3 - i) * 8)) }

func unspecified(ip *Addr) bool {
	return ip.hi == 0 && (ip.z == z4 && ip.lo == 0xffff_0000_0000 || ip.z == z6 && ip.lo == 0)
}

func loopback(ip *Addr) bool {
	if is4(ip) {
		return v4(ip, 0) == 127
	}
	return ip.z == z6 && ip.hi == 0 && ip.lo == 1
}

func multicast(ip *Addr) bool {
	if is4(ip) {
		return v4(ip, 0)&0xf0 == 0xe0
	}
	return ip.z == z6 && ip.hi>>56 == 0xff
}

func linkLocalUnicast(ip *Addr) bool {
	if is4(ip) {
		return v4(ip, 0) == 169 && v4(ip, 1) == 254
	}
	return ip.z == z6 && ip.hi>>48&0xffc0 == 0xfe80
}

func (ip Addr) IsUnspecified() bool      { return unspecified(&ip) }
func (ip Addr) IsLoopback() bool         { return loopback(&ip) }
func (ip Addr) IsMulticast() bool        { return multicast(&ip) }
func (ip Addr) IsLinkLocalUnicast() bool { return linkLocalUnicast(&ip) }

func (ip Addr) IsLinkLocalMulticast() bool {
	if is4(&ip) {
		return v4(&ip, 0) == 224 && v4(&ip, 1) == 0 && v4(&ip, 2) == 0
	}
	return ip.z == z6 && ip.hi>>48&0xff0f == 0xff02
}

func (ip Addr) IsInterfaceLocalMulticast() bool {
	return ip.z == z6 && !is4(&ip) && ip.hi>>48&0xff0f == 0xff01
}

func (ip Addr) IsPrivate() bool {
	if is4(&ip) {
		return v4(&ip, 0) == 10 || v4(&ip, 0) == 172 && v4(&ip, 1)&0xf0 == 16 || v4(&ip, 0) == 192 && v4(&ip, 1) == 168
	}
	return ip.z == z6 && ip.hi>>56&0xfe == 0xfc
}

func (ip Addr) IsGlobalUnicast() bool {
	if ip.z == z0 {
		return false
	}
	if is4(&ip) && (uint32(ip.lo) == 0 || uint32(ip.lo) == 0xffffffff) {
		return false
	}
	return !unspecified(&ip) && !loopback(&ip) && !multicast(&ip) && !linkLocalUnicast(&ip)
}

// Next gives the address after ip, and the zero Addr after the last one.
func (ip Addr) Next() Addr {
	ip.lo++
	if ip.lo == 0 {
		ip.hi++
	}
	if ip.z == z4 {
		if uint32(ip.lo) == 0 {
			return Addr{}
		}
	} else if ip.hi == 0 && ip.lo == 0 {
		return Addr{}
	}
	return ip
}

// Prev gives the address before ip, and the zero Addr before the first.
func (ip Addr) Prev() Addr {
	if ip.z == z4 {
		if uint32(ip.lo) == 0 {
			return Addr{}
		}
	} else if ip.hi == 0 && ip.lo == 0 {
		return Addr{}
	}
	if ip.lo == 0 {
		ip.hi--
	}
	ip.lo--
	return ip
}

// mask gives the first n of 128 bits. A shift by 64 or more is spelled
// out, as BPF has no word for it.
func mask(n int) (hi, lo uint64) {
	switch {
	case n <= 0:
		return 0, 0
	case n < 64:
		return ^(^uint64(0) >> uint(n)), 0
	case n == 64:
		return ^uint64(0), 0
	case n < 128:
		return ^uint64(0), ^(^uint64(0) >> uint(n-64))
	}
	return ^uint64(0), ^uint64(0)
}

// Prefix gives the network of ip with the first b bits.
//
// The result has a name so that it is built in one place: every Prefix a
// function makes on its way is 32 bytes of its stack.
func (ip Addr) Prefix(b int) (p Prefix, err error) {
	bits := b
	switch {
	case b < 0:
		err = errors.New("negative Prefix bits")
	case ip.z == z0:
	case ip.z == z4 && b > 32:
		err = errors.New("prefix length too large for IPv4")
	case ip.z == z6 && b > 128:
		err = errors.New("prefix length too large for IPv6")
	default:
		if ip.z == z4 {
			bits += 96
		}
		hi, lo := mask(bits)
		p.ip.hi, p.ip.lo, p.ip.z = ip.hi&hi, ip.lo&lo, ip.z
		p.bitsPlusOne = uint8(b) + 1
	}
	return p, err
}

// Prefix is a network: an address and how many of its bits count.
type Prefix struct {
	ip          Addr
	bitsPlusOne uint8
}

func PrefixFrom(ip Addr, bits int) Prefix {
	var b uint8
	if ip.z != z0 && bits >= 0 && bits <= bitLen(ip.z) {
		b = uint8(bits) + 1
	}
	return Prefix{ip, b}
}

func (p Prefix) Addr() Addr       { return p.ip }
func (p Prefix) Bits() int        { return int(p.bitsPlusOne) - 1 }
func (p Prefix) IsValid() bool    { return p.bitsPlusOne > 0 }
func (p Prefix) IsSingleIP() bool { return p.bitsPlusOne > 0 && int(p.bitsPlusOne)-1 == bitLen(p.ip.z) }

// Masked gives p with the bits of its address that do not count set to
// zero.
func (p Prefix) Masked() Prefix {
	if p.bitsPlusOne == 0 {
		return Prefix{}
	}
	hi, lo := mask(wide(&p))
	p.ip.hi &= hi
	p.ip.lo &= lo
	return p
}

// wide gives the bits of p as bits of the 128 an address is kept in.
func wide(p *Prefix) int {
	if p.ip.z == z4 {
		return int(p.bitsPlusOne) - 1 + 96
	}
	return int(p.bitsPlusOne) - 1
}

// Contains reports whether ip is in the network. An IPv4 address is not in
// an IPv6 network, also not as the address it is mapped to.
func (p Prefix) Contains(ip Addr) bool {
	if p.bitsPlusOne == 0 || ip.z == z0 || ip.z != p.ip.z {
		return false
	}
	hi, lo := mask(wide(&p))
	return (ip.hi^p.ip.hi)&hi == 0 && (ip.lo^p.ip.lo)&lo == 0
}

// Overlaps reports whether p and o have an address in common.
func (p Prefix) Overlaps(o Prefix) bool {
	if p.bitsPlusOne == 0 || o.bitsPlusOne == 0 || (p.ip.z == z4) != (o.ip.z == z4) {
		return false
	}
	hi, lo := mask(min(wide(&p), wide(&o)))
	return (p.ip.hi^o.ip.hi)&hi == 0 && (p.ip.lo^o.ip.lo)&lo == 0
}

// AddrPort is an address and a port.
type AddrPort struct {
	ip   Addr
	port uint16
}

func AddrPortFrom(ip Addr, port uint16) AddrPort { return AddrPort{ip, port} }

func (p AddrPort) Addr() Addr    { return p.ip }
func (p AddrPort) Port() uint16  { return p.port }
func (p AddrPort) IsValid() bool { return p.ip.z != z0 }

func (p AddrPort) Compare(p2 AddrPort) int {
	switch c := p.ip.Compare(p2.ip); {
	case c != 0:
		return c
	case p.port < p2.port:
		return -1
	case p.port > p2.port:
		return 1
	}
	return 0
}
