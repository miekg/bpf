// Package utf8 is what a BPF program gets for the functions of unicode/utf8
// that the compiler cannot compile from the standard library's own source:
// counting runes and checking that bytes are UTF-8, which are loops there
// that the kernel's verifier does not follow. Here they go one byte at a
// time. A call of one of them is compiled as a call of the function of the
// same name here.
//
// The rest of unicode/utf8, RuneLen, EncodeRune, DecodeRune, FullRune, is
// compiled from its own source, tables and all (stdSource in the compiler).
//
// It is not for importing. Just import unicode/utf8.
package utf8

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
