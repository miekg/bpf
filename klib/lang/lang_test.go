package lang

import (
	"math/rand"
	"testing"
)

// StringNext against the range loop it is the step of, on bytes that are
// mostly but not quite UTF-8.
func TestStringNext(t *testing.T) {
	check := func(s string) {
		i := 0
		for at, want := range s {
			n, r := StringNext(s, i)
			if at != i || r != want || n < 1 {
				t.Fatalf("%q at %d: got %q, %d bytes; range has %q at %d", s, i, r, n, want, at)
			}
			i += n
		}
		if i != len(s) {
			t.Fatalf("%q: ended at %d", s, i)
		}
	}
	for _, s := range []string{"", "a", "héllo, 世界 \U0001f600", "bad \xff\xc3 bytes \xe4\xb8", "\xed\xa0\x80", "\xf4\x90\x80\x80", "\xc0\x80", "\xe0\x80\x80", "\xf0\x80\x80\x80"} {
		check(s)
	}
	rng := rand.New(rand.NewSource(1))
	for range 300000 {
		p := make([]byte, rng.Intn(10))
		for i := range p {
			switch rng.Intn(4) {
			case 0:
				p[i] = byte(rng.Intn(256))
			case 1:
				p[i] = 0x80 | byte(rng.Intn(64))
			case 2:
				p[i] = 0xC0 | byte(rng.Intn(64))
			default:
				p[i] = byte(rng.Intn(128))
			}
		}
		check(string(p))
		check(string(rune(rng.Intn(0x110000))) + string(p))
	}
}
