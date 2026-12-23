package utf8

import (
	"math/rand"
	"testing"
	std "unicode/utf8"
)

// The functions here against the standard library's, on bytes that are
// mostly but not quite UTF-8.
func TestAgainstStd(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	runes := []rune{0, 'a', 0x7f, 0x80, 0x7ff, 0x800, 0xd7ff, 0xd800, 0xdfff, 0xe000, 0xfffd, 0xffff, 0x10000, 0x10ffff, 0x110000, -1}
	for _, r := range runes {
		if got, want := RuneLen(r), std.RuneLen(r); got != want {
			t.Errorf("RuneLen(%#x) = %d, want %d", r, got, want)
		}
		if got, want := ValidRune(r), std.ValidRune(r); got != want {
			t.Errorf("ValidRune(%#x) = %v, want %v", r, got, want)
		}
		var a, b [4]byte
		if n, m := EncodeRune(a[:], r), std.EncodeRune(b[:], r); n != m || a != b {
			t.Errorf("EncodeRune(%#x) = %x %d, want %x %d", r, a, n, b, m)
		}
	}
	for b := range 256 {
		if RuneStart(byte(b)) != std.RuneStart(byte(b)) {
			t.Errorf("RuneStart(%#x)", b)
		}
	}
	for range 200000 {
		var p []byte
		for len(p) < rng.Intn(12) {
			switch rng.Intn(6) {
			case 0:
				p = append(p, byte(rng.Intn(256)))
			case 1:
				p = append(p, byte(rng.Intn(128)))
			default:
				p = std.AppendRune(p, rune(rng.Intn(0x11000)<<uint(rng.Intn(5))))
			}
		}
		if rng.Intn(3) == 0 && len(p) > 0 {
			p = p[:rng.Intn(len(p))+1]
			p[rng.Intn(len(p))] ^= byte(1 << rng.Intn(8))
		}
		s := string(p)
		r1, n1 := DecodeRune(p)
		r2, n2 := std.DecodeRune(p)
		r3, n3 := DecodeRuneInString(s)
		if r1 != r2 || n1 != n2 || r3 != r2 || n3 != n2 {
			t.Fatalf("DecodeRune(%x) = %#x %d and %#x %d, want %#x %d", p, r1, n1, r3, n3, r2, n2)
		}
		if got, want := FullRune(p), std.FullRune(p); got != want {
			t.Fatalf("FullRune(%x) = %v, want %v", p, got, want)
		}
		if got, want := RuneCount(p), std.RuneCount(p); got != want || RuneCountInString(s) != want {
			t.Fatalf("RuneCount(%x) = %d, want %d", p, got, want)
		}
		if got, want := Valid(p), std.Valid(p); got != want || ValidString(s) != want {
			t.Fatalf("Valid(%x) = %v, want %v", p, got, want)
		}
	}
}
