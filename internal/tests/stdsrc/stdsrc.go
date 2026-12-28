// Package stdsrc calls the functions of the standard library that the
// compiler compiles from the standard library's own source (stdSource in
// the compiler). The test runs Run in the kernel and as plain Go on random
// packets and compares the results.
package stdsrc

import (
	"bytes"
	"crypto/subtle"
	"encoding/ascii85"
	"encoding/binary"
	"encoding/hex"
	"hash/adler32"
	"slices"
	"sort"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/miekg/bpf"
)

var (
	mem  [16]byte
	tbl  = [8]uint32{1, 5, 9, 40, 90, 150, 200, 250}
	ints [4]int
)

// Cases is how many things Run does: which one is in the first byte.
const Cases = 13

//bpf:xdp
func Run(ctx *bpf.XDP) int {
	p := ctx.Packet()
	if len(p) < 40 {
		return 1
	}
	x, y := uint64(p[1]), uint64(p[2])
	r := rune(p[3]) | rune(p[4])<<8
	copy(mem[:], p[8:24])
	b := mem[:]
	acc := uint64(0)
	// There are 512 bytes of stack for all the calls of a program together.
	// adler32.Checksum, bytes.IndexFunc and subtle.ConstantTimeCompare call
	// on into the library and need half of that or more, so Run calls them
	// itself: a case function in between is one frame more.
	switch p[0] % Cases {
	case 0:
		acc = case0(b, x, y, r)
	case 1:
		acc = case1(b, x, y, r)
	case 2:
		acc = case2(b, x, y, r)
	case 3:
		acc = case3(b, x, y, r)
	case 4:
		acc = uint64(adler32.Checksum(b)) ^ case4(b, x, y, r)
	case 5:
		acc = case5(b, x, y, r)
	case 6:
		acc = uint64(bytes.IndexFunc(b, func(c rune) bool { return c == r&0x7f })) ^ case6(b, x, y, r)
	case 7:
		acc = case7(b, x, y, r)
	case 8:
		acc = case8(b, x, y, r)
	case 9:
		acc = case9(b, x, y, r)
	case 10:
		acc = case10(b, x, y, r, p)
	case 11:
		acc = case11(b, x, y, r, p)
	case 12:
		acc = uint64(subtle.ConstantTimeCompare(b[:2], b[8:10])) ^ case12(b, x, y, r)
	}
	return int(uint32(acc^acc>>32)) | 2
}

// encoding/binary
func case0(b []byte, x, y uint64, r rune) (acc uint64) {
	s := "hello, w\u00f6rld"
	_, _, _, _, _ = b, x, y, r, s
	n := binary.PutUvarint(b, x<<20|y)
	acc = uint64(n) ^ uint64(b[1])<<8
	n = binary.PutVarint(b[8:], int64(x)-300)
	acc ^= uint64(n)<<16 ^ uint64(b[8])<<24
	return acc
}

// encoding/hex
func case1(b []byte, x, y uint64, r rune) (acc uint64) {
	s := "hello, w\u00f6rld"
	_, _, _, _, _ = b, x, y, r, s
	var d [16]byte
	n := hex.Encode(d[:], b[:8])
	acc = uint64(n) ^ uint64(d[0])<<8 ^ uint64(d[15])<<16
	acc ^= uint64(hex.EncodedLen(int(x)))<<24 ^ uint64(hex.DecodedLen(int(y)))<<40
	return acc
}

// encoding/ascii85
func case2(b []byte, x, y uint64, r rune) (acc uint64) {
	s := "hello, w\u00f6rld"
	_, _, _, _, _ = b, x, y, r, s
	var d [20]byte
	n := ascii85.Encode(d[:], b[:8])
	acc = uint64(n) ^ uint64(d[1])<<8 ^ uint64(ascii85.MaxEncodedLen(int(x)))<<16
	return acc
}

// unicode/utf16
func case3(b []byte, x, y uint64, r rune) (acc uint64) {
	s := "hello, w\u00f6rld"
	_, _, _, _, _ = b, x, y, r, s
	if utf16.IsSurrogate(r << 4) {
		acc = 1
	}
	acc ^= uint64(utf16.DecodeRune(0xd800|r&0x3ff, 0xdc00|rune(y)&0x3ff)) << 1
	r1, r2 := utf16.EncodeRune(0x10000 + r<<4)
	acc ^= uint64(r1)<<32 ^ uint64(uint32(r2))<<8 ^ uint64(utf16.RuneLen(r<<5))<<60
	return acc
}

// hash/adler32, unicode
func case4(b []byte, x, y uint64, r rune) (acc uint64) {
	s := "hello, w\u00f6rld"
	_, _, _, _, _ = b, x, y, r, s
	if unicode.IsControl(r & 0xff) {
		acc ^= 1 << 40
	}
	return acc
}

// unicode/utf8, from the end
func case5(b []byte, x, y uint64, r rune) (acc uint64) {
	s := "hello, w\u00f6rld"
	_, _, _, _, _ = b, x, y, r, s
	c, n := utf8.DecodeLastRune(b)
	acc = uint64(c) ^ uint64(n)<<32
	c, n = utf8.DecodeLastRuneInString(s[:6+int(x&7)])
	acc ^= uint64(c)<<8 ^ uint64(n)<<40
	if utf8.FullRuneInString(s[8 : 8+int(y&3)]) {
		acc ^= 1 << 48
	}
	return acc
}

// bytes, slices with a function
func case6(b []byte, x, y uint64, r rune) (acc uint64) {
	s := "hello, w\u00f6rld"
	_, _, _, _, _ = b, x, y, r, s
	acc = uint64(slices.IndexFunc(b, func(c byte) bool { return c > byte(x) })) << 8
	if slices.ContainsFunc(b, func(c byte) bool { return c&15 == byte(y)&15 }) {
		acc ^= 1 << 40
	}
	if slices.EqualFunc(b[:8], b[8:16], func(a, c byte) bool { return a&1 == c&1 }) {
		acc ^= 1 << 41
	}
	return acc
}

// slices: the least and the most, by a function
func case7(b []byte, x, y uint64, r rune) (acc uint64) {
	s := "hello, w\u00f6rld"
	_, _, _, _, _ = b, x, y, r, s
	acc = uint64(slices.MinFunc(b, func(a, c byte) int { return int(a&15) - int(c&15) }))
	acc ^= uint64(slices.MaxFunc(b, func(a, c byte) int { return int(a&15) - int(c&15) })) << 8
	return acc
}

// slices: order
func case8(b []byte, x, y uint64, r rune) (acc uint64) {
	s := "hello, w\u00f6rld"
	_, _, _, _, _ = b, x, y, r, s
	acc = uint64(slices.Compare(b[:8], b[8:16])) & 3
	if slices.IsSorted(b[:3]) {
		acc ^= 1 << 8
	}
	if slices.IsSortedFunc(b[:3], func(a, c byte) int { return int(c) - int(a) }) {
		acc ^= 1 << 9
	}
	acc ^= uint64(slices.CompareFunc(b[:4], b[4:8], func(a, c byte) int { return int(a&3) - int(c&3) })) & 3 << 10
	return acc
}

// slices: searching, and dropping what repeats
func case9(b []byte, x, y uint64, r rune) (acc uint64) {
	s := "hello, w\u00f6rld"
	_, _, _, _, _ = b, x, y, r, s
	i, ok := slices.BinarySearchFunc(tbl[:], uint32(x), func(e, t uint32) int { return int(e) - int(t) })
	acc = uint64(i)
	if ok {
		acc |= 256
	}
	for i := range 8 {
		b[i] &= 1
	}
	acc ^= uint64(len(slices.Compact(b[:8]))) << 16
	return acc
}

// sort
func case10(b []byte, x, y uint64, r rune, p bpf.Packet) (acc uint64) {
	s := "hello, w\u00f6rld"
	_, _, _, _, _ = b, x, y, r, s
	acc = uint64(sort.Search(len(tbl), func(i int) bool { return tbl[i] >= uint32(x) }))
	ints = [4]int{int(p[8]), int(p[9]), int(p[10]), int(p[11])}
	sort.Ints(ints[:])
	acc ^= uint64(ints[0])<<8 ^ uint64(ints[3])<<16 ^ uint64(sort.SearchInts(ints[:], int(y)))<<24
	return acc
}

// time
func case11(b []byte, x, y uint64, r rune, p bpf.Packet) (acc uint64) {
	s := "hello, w\u00f6rld"
	_, _, _, _, _ = b, x, y, r, s
	d := time.Duration(x<<20 | y<<12 | uint64(p[5]))
	acc = uint64(d.Truncate(time.Millisecond)) ^ uint64(d.Round(time.Millisecond))<<1
	acc ^= uint64(time.Duration(int64(x)-100).Abs()) << 40
	return acc
}

// crypto/subtle
func case12(b []byte, x, y uint64, r rune) (acc uint64) {
	s := "hello, w\u00f6rld"
	_, _, _, _, _ = b, x, y, r, s
	acc = uint64(subtle.ConstantTimeByteEq(b[0], b[1])) << 1
	acc ^= uint64(subtle.ConstantTimeEq(int32(x), int32(y))) << 2
	acc ^= uint64(subtle.ConstantTimeSelect(int(x&1), int(y), 7)) << 8
	acc ^= uint64(subtle.ConstantTimeLessOrEq(int(x), int(y))) << 3
	var d [8]byte
	subtle.ConstantTimeCopy(int(y&1), d[:], b[:8])
	acc ^= uint64(d[3]) << 24
	return acc
}
