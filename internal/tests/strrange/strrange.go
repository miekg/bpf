// Package strrange ranges over strings: constants, text in the packet and
// in memory, with every way out of such a loop. The test runs Run in the
// kernel and as plain Go on random packets and compares the results.
package strrange

import (
	"strings"

	"github.com/miekg/bpf"
)

var mem [24]byte

// Cases is how many things Run does: which one is in the first byte.
const Cases = 9

// sum adds up the runes of s and where they start.
func sum(s string) (acc uint64) {
	for i, r := range s {
		acc = acc*31 + uint64(r) + uint64(i)<<20
	}
	return acc
}

// first gives where the first rune of s is that is not ASCII: a return from
// the middle of the loop.
func first(s string) int {
	for i, r := range s {
		if r >= 0x80 {
			return i
		}
	}
	return -1
}

// texts gives the two strings the cases work on: one in memory, one in the
// packet, both as long as the packet says.
func texts(p bpf.Packet) (inMem, inPkt string) {
	x := int(p[1])
	return string(mem[:8+x%17]), string(p[8 : 8+x%25])
}

//bpf:xdp
func Run(ctx *bpf.XDP) int {
	p := ctx.Packet()
	if len(p) < 40 {
		return 1
	}
	r := rune(p[2]) | rune(p[3])<<8
	copy(mem[:], p[8:32])
	acc := uint64(0)
	switch p[0] % Cases {
	case 0:
		acc = case0(r, p)
	case 1:
		acc = case1(r, p)
	case 2:
		acc = case2(r, p)
	case 3:
		acc = case3(r, p)
	case 4:
		acc = case4(r, p)
	case 5:
		acc = case5(r, p)
	case 6:
		acc = case6(r, p)
	case 7:
		acc = case7(r, p)
	case 8:
		acc = case8(r, p)
	}
	return int(uint32(acc^acc>>32)) | 2
}

// a constant
func case0(r rune, p bpf.Packet) (acc uint64) {
	inMem, inPkt := texts(p)
	_, _ = inMem, inPkt
	acc = sum("hello, w\u00f6rld \u4e16\u754c \U0001f600")
	return acc
}

// text in memory, and in the packet
func case1(r rune, p bpf.Packet) (acc uint64) {
	inMem, inPkt := texts(p)
	_, _ = inMem, inPkt
	acc = sum(inMem) ^ sum(inPkt)<<1
	return acc
}

// more of the same
func case2(r rune, p bpf.Packet) (acc uint64) {
	inMem, inPkt := texts(p)
	_, _ = inMem, inPkt
	acc = uint64(first(inMem)) ^ uint64(first(inPkt))<<8
	return acc
}

// break and continue
func case3(r rune, p bpf.Packet) (acc uint64) {
	inMem, inPkt := texts(p)
	_, _ = inMem, inPkt
	for i, c := range inPkt {
		if c == ' ' {
			continue
		}
		if c == rune(p[4]&0x7f) {
			break
		}
		acc += uint64(i) + 1
	}
	return acc
}

// only the index, and neither
func case4(r rune, p bpf.Packet) (acc uint64) {
	inMem, inPkt := texts(p)
	_, _ = inMem, inPkt
	for i := range inMem {
		acc += uint64(i)
	}
	for range inPkt {
		acc += 1 << 32
	}
	return acc
}

// a loop in a loop
func case5(r rune, p bpf.Packet) (acc uint64) {
	inMem, inPkt := texts(p)
	_, _ = inMem, inPkt
	for _, a := range "aeiou\u00f6" {
		for i, c := range inMem {
			if a == c {
				acc += uint64(i) + 1
			}
		}
	}
	return acc
}

// the standard library's own loops
func case6(r rune, p bpf.Packet) (acc uint64) {
	inMem, inPkt := texts(p)
	_, _ = inMem, inPkt
	acc = uint64(strings.IndexFunc(inMem, func(c rune) bool { return c == r&0x7f })) & 0xff
	acc ^= uint64(strings.IndexFunc("w\u00f6rld \u4e16\u754c", func(c rune) bool { return c == 0x4e16+r&1 })) << 8
	if strings.ContainsFunc(inPkt, func(c rune) bool { return c == r&0x7f }) {
		acc ^= 1 << 40
	}
	return acc
}

// more of the same
func case7(r rune, p bpf.Packet) (acc uint64) {
	inMem, inPkt := texts(p)
	_, _ = inMem, inPkt
	acc = uint64(strings.IndexFunc(inPkt, func(c rune) bool { return c >= 0x80 || c == r&0x7f })) & 0xff
	if strings.ContainsFunc(inMem, func(c rune) bool { return c == '0' }) {
		acc ^= 1 << 40
	}
	return acc
}

// more of the same
func case8(r rune, p bpf.Packet) (acc uint64) {
	inMem, inPkt := texts(p)
	_, _ = inMem, inPkt
	t := strings.TrimLeftFunc(inMem, func(c rune) bool { return c == 'a' || c == ' ' || c == rune(p[4]&0x7f) })
	acc = uint64(len(t)) ^ sum(t)<<8
	t = strings.TrimLeftFunc(inPkt, func(c rune) bool { return c < '5' })
	acc ^= uint64(len(t)) << 4
	return acc
}

var text [16]byte

// Plain is a kind of program that does not get the kernel's iterator for
// its loops: the verifier goes through such a loop round by round, which it
// does for strings that are short.
//
//bpf:socket_filter
func Plain(ctx *bpf.SKB) int {
	var head [16]byte
	if bpf.SkbLoad(ctx, 0, &head) != 0 {
		return 1
	}
	text = head
	acc := uint64(0)
	for i, r := range "h\u00e9llo \u4e16" {
		acc = acc*31 + uint64(r) + uint64(i)<<20
	}
	for i, r := range string(text[:6+head[0]%4]) {
		if r == ' ' {
			break
		}
		acc = acc*7 + uint64(r) ^ uint64(i)<<8
	}
	return int(uint32(acc^acc>>32)) | 2
}
