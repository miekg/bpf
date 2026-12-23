// Package utf uses unicode/utf8. The test runs Run in the kernel and as
// plain Go, which has the standard library's own, and compares.
package utf

import (
	"unicode/utf8"

	"github.com/miekg/bpf"
)

var out [8]byte

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	p := ctx.Packet()
	if len(p) < 32 {
		return 1
	}
	text := p[16:32]
	sum := uint32(p[0]) << 24
	switch p[0] % 6 {
	case 0:
		r, n := utf8.DecodeRune(text[p[1]&7:])
		sum += uint32(r)<<3 + uint32(n)
	case 1:
		r, n := utf8.DecodeRuneInString(bpf.CString(text))
		sum += uint32(r)<<3 + uint32(n)
		if utf8.FullRune(text[:1+p[1]&3]) {
			sum += 1 << 23
		}
	case 2:
		sum += uint32(utf8.RuneCount(text[:p[1]&15]))
		if utf8.Valid(text[:p[1]&15]) {
			sum += 100
		}
	case 3:
		s := bpf.CString(text)
		sum += uint32(utf8.RuneCountInString(s))
		if utf8.ValidString(s) {
			sum += 100
		}
	case 4:
		r := rune(uint32(p[4]) | uint32(p[5])<<8 | uint32(p[6]&0x1f)<<16)
		n := utf8.EncodeRune(out[:], r)
		sum += uint32(n) + uint32(out[0])<<4 + uint32(out[n-1])<<12
		sum += uint32(utf8.RuneLen(r)+1) << 20
		if utf8.ValidRune(r) {
			sum++
		}
	case 5:
		// Rune by rune, the way a string is walked.
		n := 0
		for i := 0; i < 16 && n < 8; n++ {
			r, size := utf8.DecodeRune(text[i:])
			if !utf8.RuneStart(text[i]) {
				sum += 3
			}
			sum += uint32(r)
			i += size
		}
		sum += uint32(n) << 20
	}
	return sum | 0x100
}
