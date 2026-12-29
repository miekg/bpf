// Package utf8 is what a BPF program gets for the functions of unicode/utf8
// that the compiler cannot compile from the standard library's own source:
// counting the runes in bytes and checking that text is UTF-8, which are
// loops there that the kernel's verifier does not follow. Here they are a
// range over the text. A call of one of them is compiled as a call of the
// function of the same name here.
//
// The rest of unicode/utf8 is compiled from its own source (stdSource in the
// compiler).
//
// It is not for importing. Import unicode/utf8.
package utf8

import std "unicode/utf8"

// RuneCount is the number of runes in p. Bytes that are not UTF-8 count as
// one rune each.
func RuneCount(p []byte) int {
	n := 0
	for range string(p) {
		n++
	}
	return n
}

// Valid reports whether p is all valid UTF-8.
func Valid(p []byte) bool { return ValidString(string(p)) }

// ValidString reports whether s is all valid UTF-8.
func ValidString(s string) bool {
	for i, r := range s {
		// A range gives RuneError for a byte that is not UTF-8, and
		// for the three bytes that are RuneError itself.
		if r == std.RuneError && !(len(s)-i >= 3 && s[i] == 0xEF && s[i+1] == 0xBF && s[i+2] == 0xBD) {
			return false
		}
	}
	return true
}
