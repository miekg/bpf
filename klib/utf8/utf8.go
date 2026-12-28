// Package utf8 is what a BPF program gets for unicode/utf8: the compiler
// compiles a call of a function of that package as a call of the function
// of the same name here. The standard library's own is written around
// tables in package-level variables, which a library cannot have; this is
// the same thing spelled out, in the Go that compiles to BPF.
//
// The functions of unicode/utf8 that are plain Go as they stand, RuneLen,
// EncodeRune, are not here: those are compiled from the standard library's
// own source (stdSource in the compiler).
//
// It is not for importing. Just import unicode/utf8.
package utf8

// The constants are the standard library's own: a constant is a number by
// the time the compiler sees it, wherever it is from.
import std "unicode/utf8"

const (
	surrogateMin = 0xD800
	surrogateMax = 0xDFFF
)

// need gives how many bytes a rune that starts with b has, and the range
// its second byte must be in; 0 for a byte no rune starts with.
func need(b byte) (n int, lo, hi byte) {
	switch {
	case b < 0x80:
		return 1, 0, 0
	case b < 0xC2:
		return 0, 0, 0
	case b < 0xE0:
		return 2, 0x80, 0xBF
	case b == 0xE0:
		return 3, 0xA0, 0xBF
	case b == 0xED:
		return 3, 0x80, 0x9F
	case b < 0xF0:
		return 3, 0x80, 0xBF
	case b == 0xF0:
		return 4, 0x90, 0xBF
	case b < 0xF4:
		return 4, 0x80, 0xBF
	case b == 0xF4:
		return 4, 0x80, 0x8F
	}
	return 0, 0, 0
}

func cont(b byte) bool { return b&0xC0 == 0x80 }

// DecodeRune gives the first rune in p and the number of bytes it takes:
// std.RuneError and 0 for nothing, std.RuneError and 1 for bytes that are not one.
func DecodeRune(p []byte) (rune, int) {
	if len(p) == 0 {
		return std.RuneError, 0
	}
	b := p[0]
	n, lo, hi := need(b)
	switch {
	case n == 1:
		return rune(b), 1
	case n == 0 || len(p) < n || p[1] < lo || p[1] > hi:
		return std.RuneError, 1
	case n == 2:
		return rune(b&0x1F)<<6 | rune(p[1]&0x3F), 2
	case !cont(p[2]):
		return std.RuneError, 1
	case n == 3:
		return rune(b&0x0F)<<12 | rune(p[1]&0x3F)<<6 | rune(p[2]&0x3F), 3
	case !cont(p[3]):
		return std.RuneError, 1
	}
	return rune(b&0x07)<<18 | rune(p[1]&0x3F)<<12 | rune(p[2]&0x3F)<<6 | rune(p[3]&0x3F), 4
}

func DecodeRuneInString(s string) (rune, int) {
	if len(s) == 0 {
		return std.RuneError, 0
	}
	b := s[0]
	n, lo, hi := need(b)
	switch {
	case n == 1:
		return rune(b), 1
	case n == 0 || len(s) < n || s[1] < lo || s[1] > hi:
		return std.RuneError, 1
	case n == 2:
		return rune(b&0x1F)<<6 | rune(s[1]&0x3F), 2
	case !cont(s[2]):
		return std.RuneError, 1
	case n == 3:
		return rune(b&0x0F)<<12 | rune(s[1]&0x3F)<<6 | rune(s[2]&0x3F), 3
	case !cont(s[3]):
		return std.RuneError, 1
	}
	return rune(b&0x07)<<18 | rune(s[1]&0x3F)<<12 | rune(s[2]&0x3F)<<6 | rune(s[3]&0x3F), 4
}

// FullRune reports whether p starts with all the bytes of a rune. Bytes
// that are no rune are a full one, std.RuneError of one byte.
func FullRune(p []byte) bool {
	if len(p) == 0 {
		return false
	}
	n, lo, hi := need(p[0])
	switch {
	case n == 0 || len(p) >= n:
		return true
	case len(p) > 1 && (p[1] < lo || p[1] > hi):
		return true
	case len(p) > 2 && !cont(p[2]):
		return true
	}
	return false
}

// scan goes through bytes one at a time, which is what a loop the kernel
// checks quickly can do, and keeps what a decoder would know: how many
// bytes of the rune it is in are still to come, and what the next may be.
// It gives the number of runes, with every byte that is no part of one
// counted as one, as RuneCount does, and whether there were none of those.
type scan struct {
	left   int // bytes of the rune that are still to come
	lo, hi byte
	runes  int
	held   int // bytes of the rune seen so far
	valid  bool
}

func (s *scan) byte(b byte) {
	if s.left > 0 {
		if b >= s.lo && b <= s.hi {
			s.left--
			s.held++
			s.lo, s.hi = 0x80, 0xBF
			if s.left == 0 {
				s.runes++
				s.held = 0
			}
			return
		}
		// Not what was to come: the first byte was one of its own, and
		// so is every one after it, in Go's count. This one starts over.
		s.valid = false
		s.runes += s.held
		s.left, s.held = 0, 0
	}
	n, lo, hi := need(b)
	switch n {
	case 0:
		s.valid = false
		s.runes++
	case 1:
		s.runes++
	default:
		s.left, s.held, s.lo, s.hi = n-1, 1, lo, hi
	}
}

func (s *scan) end() {
	if s.left > 0 {
		s.valid = false
		s.runes += s.held
	}
}

func RuneCount(p []byte) int {
	s := scan{valid: true}
	for i := range len(p) {
		s.byte(p[i])
	}
	s.end()
	return s.runes
}

func RuneCountInString(str string) int {
	s := scan{valid: true}
	for i := range len(str) {
		s.byte(str[i])
	}
	s.end()
	return s.runes
}

func Valid(p []byte) bool {
	s := scan{valid: true}
	for i := range len(p) {
		s.byte(p[i])
	}
	s.end()
	return s.valid
}

func ValidString(str string) bool {
	s := scan{valid: true}
	for i := range len(str) {
		s.byte(str[i])
	}
	s.end()
	return s.valid
}
