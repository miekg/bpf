package bpf

import (
	"bytes"
	"math/rand"
	"testing"
)

// sum is the checksum the slow way.
func sum(b []byte) uint16 {
	s := uint32(0)
	for i, c := range b {
		if i&1 == 0 {
			s += uint32(c) << 8
		} else {
			s += uint32(c)
		}
	}
	for s > 0xffff {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

func TestSum(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for n := range 200 {
		b := make([]byte, n)
		rng.Read(b)
		if n%7 == 0 {
			for i := range b {
				b[i] = 0xff
			}
		}
		if got, want := Fold(Packet(b).Sum()), sum(b); got != want {
			t.Fatalf("%d bytes %x: %#x, want %#x", n, b, got, want)
		}
	}
}

func TestMove(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	for n := range 100 {
		src, dst := make([]byte, n), make([]byte, n+3)
		rng.Read(src)
		Move(dst, src)
		if !bytes.Equal(dst[:n], src) || !bytes.Equal(dst[n:], []byte{0, 0, 0}) {
			t.Fatalf("%d bytes: %x from %x", n, dst, src)
		}
	}
}

func TestReplyUDP(t *testing.T) {
	// 10.0.0.1:4660 to 10.0.0.2:53, with "hello" in it.
	p := []byte{
		2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 0x08, 0x00,
		0x45, 0, 0, 33, 0, 0, 0, 0, 3, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
		0x12, 0x34, 0, 53, 0, 13, 0, 0, 'h', 'e', 'l', 'l', 'o',
	}
	off, v6 := Packet(p).UDP(5)
	if off != 34 || v6 {
		t.Fatalf("UDP found at %d, IPv6 %v", off, v6)
	}
	if off, _ := Packet(p).UDP(6); off != 0 {
		t.Fatalf("UDP with 6 bytes found at %d", off)
	}
	Packet(p).ReplyUDP(off, v6)
	want := []byte{
		1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 0x08, 0x00,
		0x45, 0, 0, 33, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1,
		0, 53, 0x12, 0x34, 0, 13, 0, 0, 'h', 'e', 'l', 'l', 'o',
	}
	if !bytes.Equal(append(bytes.Clone(p[:24]), p[26:40]...), append(bytes.Clone(want[:24]), want[26:40]...)) {
		t.Fatalf("got  %x\nwant %x", p, want)
	}
	// Checksums that are right add up to nothing.
	if c := sum(p[14:34]); c != 0 {
		t.Errorf("IP checksum is off by %#x", c)
	}
	pseudo := append(bytes.Clone(p[26:34]), append([]byte{0, 17, 0, 13}, p[34:]...)...)
	if c := sum(pseudo); c != 0 {
		t.Errorf("UDP checksum is off by %#x", c)
	}
}

func TestHeaders(t *testing.T) {
	// 192.0.2.1 to 198.51.100.2, UDP, in an Ethernet frame.
	p := Packet(make([]byte, 64))
	if p[:10].EtherType() != 0 || p.Src().IsValid() {
		t.Error("a packet of zeros has a type or a source")
	}
	p[12], p[13], p[14], p[23] = 0x08, 0x00, 0x45, 17
	copy(p[26:], []byte{192, 0, 2, 1, 198, 51, 100, 2})
	ip, ok := p.IPv4()
	if !ok || ip.Proto != 17 || ip.Src != [4]byte{192, 0, 2, 1} || p.EtherType() != 0x0800 {
		t.Errorf("IPv4: %+v, %v", ip, ok)
	}
	if _, ok := p.IPv6(); ok {
		t.Error("an IPv4 packet has an IPv6 header")
	}
	if src, dst := p.Src().String(), p.Dst().String(); src != "192.0.2.1" || dst != "198.51.100.2" {
		t.Errorf("from %s to %s", src, dst)
	}
	if _, ok := p[:30].IPv4(); ok || p[:30].Src().IsValid() {
		t.Error("a cut off packet has an IPv4 header")
	}
	clear(p)
	p[12], p[13], p[20] = 0x86, 0xdd, 17
	p[22], p[37], p[38], p[53] = 0x20, 1, 0x20, 2
	ip6, ok := p.IPv6()
	if !ok || ip6.Next != 17 || p.Src().String() != "2000::1" || p.Dst().String() != "2000::2" {
		t.Errorf("IPv6: %+v, %v, from %s to %s", ip6, ok, p.Src(), p.Dst())
	}
	if off, v6 := p.UDP(2); off != 54 || !v6 {
		t.Errorf("UDP at %d, IPv6 %v", off, v6)
	}
}
