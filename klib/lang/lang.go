// Package lang is what the compiler calls for the parts of the language
// that are easier written in Go than in instructions. Nobody imports it:
// the compiler loads it with a program that needs it.
package lang

import "unicode/utf8"

// StringNext is the step of a range over a string: how many bytes the rune
// takes that starts at byte i of s, which must be there, and the rune. Bytes
// that are not UTF-8 are utf8.RuneError, one byte at a time.
//
// It is utf8.DecodeRuneInString(s[i:]) with the results the other way
// round, written out: a round of a loop should not be two calls deep, or
// need a string of its own in the frame.
func StringNext(s string, i int) (int, rune) {
	c := s[i]
	if c < utf8.RuneSelf {
		return 1, rune(c)
	}
	// How long the rune is by its first byte, and what its second byte
	// may be: that is where the encodings that are too long, the
	// surrogates and what is past the last rune are kept out.
	size, r := 0, rune(0)
	lo, hi := byte(0x80), byte(0xBF)
	switch {
	case c < 0xC2:
		return 1, utf8.RuneError
	case c < 0xE0:
		size, r = 2, rune(c&0x1F)
	case c < 0xF0:
		size, r = 3, rune(c&0x0F)
		if c == 0xE0 {
			lo = 0xA0
		} else if c == 0xED {
			hi = 0x9F
		}
	case c < 0xF5:
		size, r = 4, rune(c&0x07)
		if c == 0xF0 {
			lo = 0x90
		} else if c == 0xF4 {
			hi = 0x8F
		}
	default:
		return 1, utf8.RuneError
	}
	if len(s)-i < size {
		return 1, utf8.RuneError
	}
	b := s[i+1]
	if b < lo || b > hi {
		return 1, utf8.RuneError
	}
	r = r<<6 | rune(b&0x3F)
	if size == 2 {
		return 2, r
	}
	if b = s[i+2]; b < 0x80 || b > 0xBF {
		return 1, utf8.RuneError
	}
	r = r<<6 | rune(b&0x3F)
	if size == 3 {
		return 3, r
	}
	if b = s[i+3]; b < 0x80 || b > 0xBF {
		return 1, utf8.RuneError
	}
	return 4, r<<6 | rune(b&0x3F)
}
