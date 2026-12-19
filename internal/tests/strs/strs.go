// Package strs exercises strings: constants, strings made from the packet
// and from arrays, comparison, slicing, searching, trimming and cutting. The
// test runs its programs both in the kernel and as plain Go and compares the
// results, panics included.
package strs

import (
	"bytes"
	"strings"

	"github.com/miekg/bpf/bpf"
)

type verb string

const (
	get  verb = "GET"
	put  verb = "PUT"
	post verb = "POST"
)

var names [4][8]byte

func mix(h, v uint64) uint64 {
	h ^= v
	h *= 0x100000001b3
	return h
}

// hash is called with strings of the packet, of arrays and constants.
func hash(s string) uint64 {
	h := uint64(len(s))
	for i := 0; i < len(s); i++ {
		h = mix(h, uint64(s[i]))
	}
	return h
}

func method(s verb) uint64 {
	switch s {
	case get:
		return 1
	case put:
		return 2
	case post:
		return 3
	case "":
		return 4
	}
	if strings.HasPrefix(string(s), "HE") {
		return 5
	}
	return 0
}

// pick returns one of several constants.
func pick(i int) string {
	switch i & 3 {
	case 0:
		return "GET"
	case 1:
		return "bash"
	case 2:
		return ".conf"
	}
	return ""
}

// word returns the start of a slice as a string of the same kind.
func word(b []byte, n int) string { return string(b[:n]) }

// field returns the text before the first space. Written with IndexByte on
// purpose: strings.Cut, which go fix suggests here, is not available in BPF.
func field(s string) string {
	if i := strings.IndexByte(s, ' '); i >= 0 { //nolint:modernize
		return s[:i]
	}
	return s
}

func b2u(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	if len(pkt) < 64 {
		return 1
	}
	a, b, c := int(pkt[0]&15), int(pkt[1]&31), int(pkt[2])
	h := uint64(14695981039346656037)

	// Many small functions: the verifier follows a loop over a string
	// once for each length it can have, and what comes after it in the
	// same function as often.
	h = constants(h, a, c)
	h = picked(h, a, c)
	h = words(h, pkt)
	h = pairs(h, pkt, c)
	h = cut(h, pkt, a, b, c)
	h = comm(h, pkt, a, c)
	h = kept(h, pkt, c)
	h = search(h, pkt)
	return uint32(h) ^ uint32(h>>32) | 1
}

// Search and Parts are programs of their own: each program gets its own
// share of the verifier's patience.

// Search looks for strings in strings and puts them in order.
//
//bpf:xdp
func Search(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	if len(pkt) < 64 {
		return 1
	}
	h := uint64(pkt[0])
	h = find(h, pkt)
	h = order(h, pkt, int(pkt[2]))
	return uint32(h) ^ uint32(h>>32) | 1
}

// Parts takes strings apart.
//
//bpf:xdp
func Parts(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	if len(pkt) < 64 {
		return 1
	}
	h := uint64(pkt[0])
	h = trim(h, pkt)
	h = cuts(h, pkt)
	return uint32(h) ^ uint32(h>>32) | 1
}

// ascii reports whether the test says that the words in the packet are
// ASCII. Go folds case and trims white space as Unicode has them, BPF as
// ASCII does, so only then do the two agree.
func ascii(pkt []byte) bool { return pkt[5]&1 == 0 }

func constants(h uint64, a, c int) uint64 {
	const greeting = "hello, world"
	h = mix(h, hash(greeting))
	h = mix(h, uint64(greeting[a%len(greeting)]))
	h = mix(h, hash(greeting[a%8:]))
	if c&1 == 0 {
		h = mix(h, hash(greeting[a:])) // panics when a > 12
	}
	if c&2 == 0 {
		h = mix(h, uint64(greeting[a])) // panics when a >= 12
	}
	h = mix(h, hash(field("ab cd")))
	h = mix(h, hash(field(greeting[a&7:])))
	return h
}

func picked(h uint64, a, c int) uint64 {
	s := pick(c)
	h = mix(h, hash(s))
	h = mix(h, b2u(s == pick(a)))
	h = mix(h, b2u(s != "bash")<<1)
	h = mix(h, b2u(s == "")<<2)
	h = mix(h, b2u("" != s)<<3)
	h = mix(h, b2u(strings.HasSuffix(s, "sh")))
	h = mix(h, b2u(strings.HasPrefix(s, ".")))

	// A constant copied into an array.
	var buf [8]byte
	n := copy(buf[:], s)
	h = mix(h, uint64(n))
	h = mix(h, hash(string(buf[:n])))
	return h
}

// The packet holds words that end in a zero byte, at 8, 24 and 40.
func words(h uint64, pkt []byte) uint64 {
	w := bpf.CString(pkt[8:24])
	h = mix(h, uint64(len(w)))
	h = mix(h, method(verb(w)))
	if w == "GET" || w == "bash" {
		h = mix(h, 77)
	}
	h = mix(h, b2u(strings.HasSuffix(w, ".conf"))<<4)
	return mix(h, hash(w))
}

func pairs(h uint64, pkt []byte, c int) uint64 {
	w, x := bpf.CString(pkt[8:24]), bpf.CString(pkt[24:40])
	h = mix(h, b2u(w == x))
	h = mix(h, b2u(w != x)<<1)
	h = mix(h, b2u(strings.HasPrefix(w, x))<<2)
	h = mix(h, b2u(strings.HasSuffix(w, x))<<3)
	h = mix(h, b2u(w == pick(c))<<5)
	h = mix(h, b2u(bytes.Equal(pkt[8:12], pkt[24:28]))<<6)
	h = mix(h, b2u(bytes.HasPrefix(pkt[8:16], []byte(nil))))
	return h
}

// A string cut from the packet, with a length from the packet.
func cut(h uint64, pkt []byte, a, b, c int) uint64 {
	t := word(pkt[40:56], a)
	h = mix(h, hash(field(t)))
	if c&4 == 0 && len(t) > 0 {
		h = mix(h, uint64(t[b&7])) // panics when b&7 >= a
	}
	if c&8 == 0 {
		h = mix(h, hash(t[b&7:])) // panics when b&7 > a
	}
	return h
}

// A name as the kernel keeps them: in an array, zero padded.
func comm(h uint64, pkt []byte, a, c int) uint64 {
	var comm [16]byte
	copy(comm[:], pkt[8:24])
	name := bpf.CString(comm[:])
	h = mix(h, b2u(name == "bash"))
	h = mix(h, b2u(name == "sshd")<<1)
	h = mix(h, b2u(strings.HasPrefix(name, "ba"))<<2)
	h = mix(h, b2u(name == bpf.CString(pkt[24:40]))<<3)
	h = mix(h, b2u(bpf.CString(pkt[24:40]) == name)<<4)
	h = mix(h, b2u(name == pick(c))<<5)
	h = mix(h, method(verb(name)))
	h = mix(h, uint64(len(field(name))))
	if c&16 == 0 {
		h = mix(h, hash(name[a:])) // panics when a > len(name)
	}
	return h
}

// Names kept in a package-level array.
func kept(h uint64, pkt []byte, c int) uint64 {
	var comm [8]byte
	copy(comm[:], pkt[8:16])
	name := bpf.CString(comm[:])
	slot := &names[c&3]
	old := bpf.CString(slot[:])
	h = mix(h, b2u(old == name))
	h = mix(h, hash(old))
	*slot = [8]byte{}
	copy(slot[:], name)
	return h
}

func search(h uint64, pkt []byte) uint64 {
	h = mix(h, uint64(bytes.IndexByte(pkt[8:24], 0)))
	h = mix(h, uint64(bytes.IndexByte(pkt[8:24], pkt[3])))
	s := word(pkt[40:56], 16)
	h = mix(h, uint64(strings.IndexByte(s, 'a')))
	h = mix(h, uint64(strings.IndexByte("hello", pkt[4])))
	return h
}

// ends says how long a string is and what it starts and ends with, which
// tells one part of a string from another without a loop.
func ends(s string) uint64 {
	if len(s) == 0 {
		return 7
	}
	return uint64(len(s))<<16 | uint64(s[0])<<8 | uint64(s[len(s)-1])
}

// Searching for more than a byte, and from the end.
func find(h uint64, pkt []byte) uint64 {
	w, x := bpf.CString(pkt[8:24]), bpf.CString(pkt[24:40])
	h = findConst(h, w)
	h = mix(h, uint64(strings.Index(w, x)))
	h = findVar(h, w, bpf.CString(pkt[24:28]))
	h = findLast(h, w, pkt[3])
	return findBytes(h, pkt)
}

func findConst(h uint64, w string) uint64 {
	h = mix(h, uint64(strings.Index(w, "sh")))
	h = mix(h, uint64(strings.Index(w, ".")))
	h = mix(h, uint64(strings.Index(w, "")))
	h = mix(h, b2u(strings.Contains(w, ".c")))
	// The index is a number like any other.
	if i := strings.Index(w, "o"); i >= 0 {
		h = mix(h, uint64(w[i])+ends(w[i:]))
	}
	return h
}

// The verifier follows a search for a string in a string for every place
// in the one and every byte of the other: short ones here.
func findVar(h uint64, w, x string) uint64 {
	h = mix(h, uint64(strings.Index("a.conf and bash", x)))
	h = mix(h, uint64(strings.Index("", x)))
	h = mix(h, b2u(strings.Contains(w, x))<<1)
	h = mix(h, b2u(strings.Contains(x, " "))<<2)
	return h
}

func findLast(h uint64, w string, c byte) uint64 {
	h = mix(h, uint64(strings.LastIndexByte(w, 'a')))
	h = mix(h, uint64(strings.LastIndexByte(w, c)))
	return h
}

func findBytes(h uint64, pkt []byte) uint64 {
	h = mix(h, uint64(bytes.Index(pkt[8:24], pkt[24:26])))
	h = mix(h, b2u(bytes.Contains(pkt[8:24], pkt[40:41])))
	h = mix(h, uint64(bytes.LastIndexByte(pkt[8:24], 0)))
	return h
}

// The order of two strings, and equality whatever the case.
func order(h uint64, pkt []byte, c int) uint64 {
	w, x := bpf.CString(pkt[8:24]), bpf.CString(pkt[24:40])
	h = compare(h, w, x, pick(c))
	h = mix(h, uint64(bytes.Compare(pkt[8:12], pkt[24:28])))
	h = mix(h, uint64(bytes.Compare(pkt[8:10], pkt[8:12])))
	if ascii(pkt) {
		h = fold(h, w, x)
		h = mix(h, b2u(bytes.EqualFold(pkt[8:12], pkt[24:28])))
	}
	return h
}

func compare(h uint64, w, x, p string) uint64 {
	h = mix(h, uint64(strings.Compare(w, x)))
	h = mix(h, uint64(strings.Compare(w, "bash")))
	h = mix(h, uint64(strings.Compare(p, w)))
	h = mix(h, uint64(strings.Compare(w, "")))
	h = mix(h, uint64(strings.Compare("", x)))
	return h
}

func fold(h uint64, w, x string) uint64 {
	h = mix(h, b2u(strings.EqualFold(w, x)))
	h = mix(h, b2u(strings.EqualFold(w, "GeT"))<<1)
	h = mix(h, b2u(strings.EqualFold("BASH", x))<<2)
	h = mix(h, b2u(strings.EqualFold(w, ""))<<3)
	return h
}

// Parts of a string: without what is at its start or end.
func trim(h uint64, pkt []byte) uint64 {
	w, x := bpf.CString(pkt[8:24]), bpf.CString(pkt[24:40])
	h = trimEnds(h, w, x)
	h = trimBytes(h, pkt)
	if ascii(pkt) {
		h = trimSpaces(h, w, x)
		h = spaceBytes(h, pkt)
	}
	return h
}

func trimEnds(h uint64, w, x string) uint64 {
	h = mix(h, ends(strings.TrimPrefix(w, "GE")))
	h = mix(h, ends(strings.TrimPrefix(w, x)))
	h = mix(h, ends(strings.TrimPrefix(w, "")))
	h = mix(h, ends(strings.TrimSuffix(w, ".conf")))
	h = mix(h, ends(strings.TrimSuffix(w, x)))
	return h
}

func trimSpaces(h uint64, w, x string) uint64 {
	h = mix(h, hash(strings.TrimSpace(w)))
	h = mix(h, ends(strings.TrimSpace(" \t padded\r\n")))
	h = mix(h, ends(strings.TrimSpace(strings.TrimPrefix(x, "x"))))
	return h
}

// The same on the packet itself, and on an array.
func trimBytes(h uint64, pkt []byte) uint64 {
	h = mix(h, ends(string(bytes.TrimPrefix(pkt[8:24], pkt[24:26]))))
	h = mix(h, ends(string(bytes.TrimSuffix(pkt[8:12], pkt[26:28]))))
	var buf [16]byte
	copy(buf[:], pkt[40:56])
	name := bpf.CString(buf[:])
	h = mix(h, ends(strings.TrimPrefix(name, "sh")))
	h = mix(h, ends(strings.TrimSuffix(name, "sh")))
	return h
}

func spaceBytes(h uint64, pkt []byte) uint64 {
	t := bytes.TrimSpace(pkt[40:56])
	h = mix(h, uint64(len(t)))
	if len(t) > 0 {
		h = mix(h, uint64(t[0])<<8|uint64(t[len(t)-1]))
	}
	var buf [16]byte
	copy(buf[:], pkt[40:56])
	h = mix(h, ends(strings.TrimSpace(bpf.CString(buf[:]))))
	return h
}

// A string cut in two.
func cuts(h uint64, pkt []byte) uint64 {
	w, x := bpf.CString(pkt[8:24]), bpf.CString(pkt[24:40])
	h = cutConst(h, w)
	h = cutVar(h, w, x)
	return cutBytes(h, pkt)
}

func cutConst(h uint64, w string) uint64 {
	before, after, ok := strings.Cut(w, ".")
	h = mix(h, hash(before)^hash(after)<<1^b2u(ok))
	if ok {
		// A part of a part.
		name, ext, n := strings.Cut(after, "n")
		h = mix(h, ends(name)^ends(ext)<<1^b2u(n))
	}
	before, after, ok = strings.Cut(w, "sh")
	h = mix(h, ends(before)^ends(after)<<1^b2u(ok))
	return h
}

func cutVar(h uint64, w, x string) uint64 {
	before, after, ok := strings.Cut(w, x)
	h = mix(h, ends(before)^ends(after)<<1^b2u(ok))
	if key, value, ok := strings.Cut("mode=fast", x); ok {
		h = mix(h, ends(key)^ends(value))
	}
	// Nothing to cut, and nothing to cut with.
	_, rest, ok := strings.Cut("", x)
	h = mix(h, ends(rest)<<1^b2u(ok))
	before, after, ok = strings.Cut(x, "")
	h = mix(h, ends(before)^ends(after)<<1^b2u(ok))
	h = mix(h, ends(strings.TrimSuffix("", x))^ends(strings.TrimSpace("")))
	return h
}

func cutBytes(h uint64, pkt []byte) uint64 {
	head, tail, found := bytes.Cut(pkt[8:24], pkt[24:25])
	h = mix(h, uint64(len(head))<<8|uint64(len(tail))<<1|b2u(found))
	if len(tail) > 1 {
		h = mix(h, uint64(tail[1]))
	}
	return h
}
