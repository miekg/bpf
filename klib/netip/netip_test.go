package netip

import (
	"math/rand"
	std "net/netip"
	"testing"
	"unsafe"
)

// from makes an Addr here of one of the standard library.
func from(a std.Addr) Addr {
	switch {
	case !a.IsValid():
		return Addr{}
	case a.Is4():
		return AddrFrom4(a.As4())
	}
	return AddrFrom16(a.As16())
}

func same(t *testing.T, what string, got Addr, want std.Addr) {
	t.Helper()
	if !want.IsValid() && !got.IsValid() {
		return // which of the addresses that are none it is, is not seen from outside
	}
	if got != from(want) {
		t.Fatalf("%s: %+v, want %v", what, got, want)
	}
}

func TestLayout(t *testing.T) {
	if unsafe.Sizeof(Addr{}) != unsafe.Sizeof(std.Addr{}) || unsafe.Sizeof(Prefix{}) != unsafe.Sizeof(std.Prefix{}) || unsafe.Sizeof(AddrPort{}) != unsafe.Sizeof(std.AddrPort{}) {
		t.Fatal("the types are not the size of the standard library's")
	}
	// The address itself is where the standard library has it.
	a := std.MustParseAddr("2001:db8::1")
	if got := *(*[2]uint64)(unsafe.Pointer(&a)); got != [2]uint64{0x20010db800000000, 1} {
		t.Fatalf("a net/netip.Addr is laid out as %x", got)
	}
	p := std.PrefixFrom(a, 77)
	if got := *(*uint8)(unsafe.Add(unsafe.Pointer(&p), unsafe.Offsetof(Prefix{}.bitsPlusOne))); got != 78 {
		t.Fatalf("the bits of a net/netip.Prefix are not where they are here: %d", got)
	}
	ap := std.AddrPortFrom(a, 0x1234)
	if got := *(*uint16)(unsafe.Add(unsafe.Pointer(&ap), unsafe.Offsetof(AddrPort{}.port))); got != 0x1234 {
		t.Fatalf("the port of a net/netip.AddrPort is not where it is here: %#x", got)
	}
}

func TestAgainstStd(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	special := [][]byte{
		{0, 0, 0, 0}, {127, 0, 0, 1}, {10, 1, 2, 3}, {172, 16, 0, 1}, {172, 32, 0, 1}, {192, 168, 1, 1}, {169, 254, 1, 1},
		{224, 0, 0, 1}, {224, 0, 1, 1}, {255, 255, 255, 255}, {8, 8, 8, 8},
	}
	addr := func() std.Addr {
		switch rng.Intn(8) {
		case 0:
			return std.Addr{}
		case 1:
			return std.AddrFrom4([4]byte(special[rng.Intn(len(special))]))
		case 2, 3:
			var a [4]byte
			rng.Read(a[:])
			return std.AddrFrom4(a)
		case 4:
			var a [16]byte
			a[10], a[11] = 0xff, 0xff
			copy(a[12:], special[rng.Intn(len(special))])
			return std.AddrFrom16(a)
		case 5:
			var a [16]byte
			copy(a[:], [][]byte{{0xff, 0x02}, {0xff, 0x01}, {0xfe, 0x80}, {0xfc}, {0xfd}, {}, {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}[rng.Intn(7)])
			a[15] = byte(rng.Intn(3))
			if rng.Intn(4) == 0 {
				a[15] = 0xff
			}
			return std.AddrFrom16(a)
		}
		var a [16]byte
		rng.Read(a[:])
		return std.AddrFrom16(a)
	}
	for range 300000 {
		a, b := addr(), addr()
		if rng.Intn(3) == 0 && b.IsValid() {
			// Close to a: the same network, mostly.
			if p, err := a.Prefix(rng.Intn(a.BitLen() + 1)); err == nil && p.IsValid() {
				b = p.Addr()
			}
		}
		x, y := from(a), from(b)
		checks := []struct {
			name      string
			got, want any
		}{
			{"IsValid", x.IsValid(), a.IsValid()}, {"Is4", x.Is4(), a.Is4()}, {"Is6", x.Is6(), a.Is6()},
			{"Is4In6", x.Is4In6(), a.Is4In6()}, {"BitLen", x.BitLen(), a.BitLen()},
			{"Compare", x.Compare(y), a.Compare(b)}, {"Less", x.Less(y), a.Less(b)},
			{"IsUnspecified", x.IsUnspecified(), a.IsUnspecified()}, {"IsLoopback", x.IsLoopback(), a.IsLoopback()},
			{"IsMulticast", x.IsMulticast(), a.IsMulticast()}, {"IsPrivate", x.IsPrivate(), a.IsPrivate()},
			{"IsLinkLocalUnicast", x.IsLinkLocalUnicast(), a.IsLinkLocalUnicast()},
			{"IsLinkLocalMulticast", x.IsLinkLocalMulticast(), a.IsLinkLocalMulticast()},
			{"IsInterfaceLocalMulticast", x.IsInterfaceLocalMulticast(), a.IsInterfaceLocalMulticast()},
			{"IsGlobalUnicast", x.IsGlobalUnicast(), a.IsGlobalUnicast()},
			{"As16", x.As16(), a.As16()},
		}
		for _, c := range checks {
			if c.got != c.want {
				t.Fatalf("%v and %v: %s is %v, want %v", a, b, c.name, c.got, c.want)
			}
		}
		same(t, "Unmap", x.Unmap(), a.Unmap())
		same(t, "Next", x.Next(), a.Next())
		same(t, "Prev", x.Prev(), a.Prev())
		if a.Is4() || a.Is4In6() {
			if x.As4() != a.As4() {
				t.Fatalf("%v: As4", a)
			}
		}
		bits := rng.Intn(140) - 5
		p, err := x.Prefix(bits)
		q, err2 := a.Prefix(bits)
		if (err != nil) != (err2 != nil) || p.Bits() != q.Bits() || p.IsValid() != q.IsValid() || p.Addr() != from(q.Addr()) {
			t.Fatalf("%v.Prefix(%d): %+v %v, want %v %v", a, bits, p, err, q, err2)
		}
		p, q = PrefixFrom(x, bits), std.PrefixFrom(a, bits)
		p2, q2 := PrefixFrom(y, rng.Intn(130)), std.PrefixFrom(b, 0)
		q2 = std.PrefixFrom(b, p2.Bits())
		if p2.Bits() < 0 {
			q2 = std.PrefixFrom(b, 200)
		}
		checks = checks[:0]
		checks = append(checks, []struct {
			name      string
			got, want any
		}{
			{"Prefix.IsValid", p.IsValid(), q.IsValid()}, {"Prefix.Bits", p.Bits(), q.Bits()},
			{"Prefix.IsSingleIP", p.IsSingleIP(), q.IsSingleIP()}, {"Prefix.Contains", p.Contains(y), q.Contains(b)},
			{"Prefix.Contains self", p.Contains(x), q.Contains(a)}, {"Prefix.Overlaps", p.Overlaps(p2), q.Overlaps(q2)},
			{"Masked.Bits", p.Masked().Bits(), q.Masked().Bits()},
		}...)
		for _, c := range checks {
			if c.got != c.want {
				t.Fatalf("%v and %v: %s is %v, want %v", q, q2, c.name, c.got, c.want)
			}
		}
		same(t, "Prefix.Addr", p.Addr(), q.Addr())
		same(t, "Masked.Addr", p.Masked().Addr(), q.Masked().Addr())
		ap, aq := AddrPortFrom(x, uint16(bits)), std.AddrPortFrom(a, uint16(bits))
		ap2, aq2 := AddrPortFrom(y, 7), std.AddrPortFrom(b, 7)
		if ap.Port() != aq.Port() || ap.IsValid() != aq.IsValid() || ap.Compare(ap2) != aq.Compare(aq2) || ap.Addr() != from(aq.Addr()) {
			t.Fatalf("AddrPort of %v", aq)
		}
	}
}
