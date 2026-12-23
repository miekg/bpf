// Package utf8 is what a BPF program gets for unicode/utf8: the compiler
// compiles a call of a function of that package as a call of the function
// of the same name here. The standard library's own is written around
// tables in package-level variables, which a library cannot have; this is
// the same thing spelled out, in the Go that compiles to BPF.
//
// It is not for importing. Import unicode/utf8.
package utf8

const (
	RuneError = '\uFFFD'
	MaxRune   = '\U0010FFFF'
	UTFMax    = 4
	RuneSelf  = 0x80

	surrogateMin = 0xD800
	surrogateMax = 0xDFFF
)

// RuneLen is the number of bytes r takes, or -1 if it is not a rune that
// can be written.
func RuneLen(r rune) int {
	switch {
	case r < 0:
		return -1
	case r < 0x80:
		return 1
	case r < 0x800:
		return 2
	case surrogateMin <= r && r <= surrogateMax:
		return -1
	case r < 0x10000:
		return 3
	case r <= MaxRune:
		return 4
	}
	return -1
}

func ValidRune(r rune) bool {
	return 0 <= r && r < surrogateMin || surrogateMax < r && r <= MaxRune
}

// RuneStart reports whether b could be the first byte of a rune.
func RuneStart(b byte) bool { return b&0xC0 != 0x80 }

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
// RuneError and 0 for nothing, RuneError and 1 for bytes that are not one.
func DecodeRune(p []byte) (rune, int) {
	if len(p) == 0 {
		return RuneError, 0
	}
	b := p[0]
	n, lo, hi := need(b)
	switch {
	case n == 1:
		return rune(b), 1
	case n == 0 || len(p) < n || p[1] < lo || p[1] > hi:
		return RuneError, 1
	case n == 2:
		return rune(b&0x1F)<<6 | rune(p[1]&0x3F), 2
	case !cont(p[2]):
		return RuneError, 1
	case n == 3:
		return rune(b&0x0F)<<12 | rune(p[1]&0x3F)<<6 | rune(p[2]&0x3F), 3
	case !cont(p[3]):
		return RuneError, 1
	}
	return rune(b&0x07)<<18 | rune(p[1]&0x3F)<<12 | rune(p[2]&0x3F)<<6 | rune(p[3]&0x3F), 4
}

func DecodeRuneInString(s string) (rune, int) {
	if len(s) == 0 {
		return RuneError, 0
	}
	b := s[0]
	n, lo, hi := need(b)
	switch {
	case n == 1:
		return rune(b), 1
	case n == 0 || len(s) < n || s[1] < lo || s[1] > hi:
		return RuneError, 1
	case n == 2:
		return rune(b&0x1F)<<6 | rune(s[1]&0x3F), 2
	case !cont(s[2]):
		return RuneError, 1
	case n == 3:
		return rune(b&0x0F)<<12 | rune(s[1]&0x3F)<<6 | rune(s[2]&0x3F), 3
	case !cont(s[3]):
		return RuneError, 1
	}
	return rune(b&0x07)<<18 | rune(s[1]&0x3F)<<12 | rune(s[2]&0x3F)<<6 | rune(s[3]&0x3F), 4
}

// FullRune reports whether p starts with all the bytes of a rune. Bytes
// that are no rune are a full one, RuneError of one byte.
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

// EncodeRune writes r to p, which must have the room, and gives the number
// of bytes written. What is not a rune is written as RuneError.
func EncodeRune(p []byte, r rune) int {
	switch n := RuneLen(r); n {
	case 1:
		p[0] = byte(r)
		return 1
	case 2:
		_ = p[1]
		p[0] = 0xC0 | byte(r>>6)
		p[1] = 0x80 | byte(r)&0x3F
		return 2
	case 4:
		_ = p[3]
		p[0] = 0xF0 | byte(r>>18)
		p[1] = 0x80 | byte(r>>12)&0x3F
		p[2] = 0x80 | byte(r>>6)&0x3F
		p[3] = 0x80 | byte(r)&0x3F
		return 4
	case -1:
		r = RuneError
	}
	_ = p[2]
	p[0] = 0xE0 | byte(r>>12)
	p[1] = 0x80 | byte(r>>6)&0x3F
	p[2] = 0x80 | byte(r)&0x3F
	return 3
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
