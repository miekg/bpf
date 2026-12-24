package pkt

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
		if got, want := Fold(Sum(b)), sum(b); got != want {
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
	off, v6 := FindUDP(p, 5)
	if off != 34 || v6 {
		t.Fatalf("UDP found at %d, IPv6 %v", off, v6)
	}
	if off, _ := FindUDP(p, 6); off != 0 {
		t.Fatalf("UDP with 6 bytes found at %d", off)
	}
	ReplyUDP(p, off, v6)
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
