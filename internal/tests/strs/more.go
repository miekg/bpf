package strs

import (
	"bytes"
	"strings"

	"github.com/miekg/bpf"
)

// More: the last place of a string in a string, how often it is there, the
// first of a set of characters, and trimming such a set.
//
//bpf:xdp
func More(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	if len(pkt) < 64 {
		return 1
	}
	h := uint64(pkt[0])
	w, x := bpf.CString(pkt[8:24]), bpf.CString(pkt[24:40])
	h = last(h, w, x, pkt)
	h = counts(h, w, x, pkt)
	h = anyOf(h, w, pkt)
	h = trimSets(h, w, pkt)
	return uint32(h) ^ uint32(h>>32) | 1
}

func last(h uint64, w, x string, pkt []byte) uint64 {
	h = mix(h, uint64(strings.LastIndex(w, "sh")))
	h = mix(h, uint64(strings.LastIndex(w, ".")))
	h = mix(h, uint64(strings.LastIndex(w, x)))
	h = mix(h, uint64(strings.LastIndex("sh.sh", x)))
	h = mix(h, uint64(strings.LastIndex(w, "")))
	h = mix(h, uint64(strings.LastIndex("", x)))
	h = mix(h, uint64(bytes.LastIndex(pkt[8:24], pkt[24:26])))
	if i := strings.LastIndex(w, "a"); i >= 0 {
		h = mix(h, ends(w[i:])) // the index is one into w
	}
	return h
}

func counts(h uint64, w, x string, pkt []byte) uint64 {
	h = mix(h, uint64(strings.Count(w, "sh")))
	h = mix(h, uint64(strings.Count(w, "a")))
	h = mix(h, uint64(strings.Count(w, "  ")))
	h = mix(h, uint64(strings.Count("shshsh", x)))
	h = mix(h, uint64(strings.Count("", x)))
	h = mix(h, uint64(bytes.Count(pkt[8:24], pkt[24:25])))
	h = mix(h, uint64(bytes.Count(pkt[8:24], pkt[24:26])))
	// With nothing to look for Go counts characters and BPF bytes, which
	// is the same when the packet has ASCII only.
	if pkt[5]&1 == 0 {
		h = mix(h, uint64(strings.Count(w, x)))
		h = mix(h, uint64(strings.Count(w, "")))
	} else if x != "" {
		h = mix(h, uint64(strings.Count(w, x)))
	}
	return h
}

func anyOf(h uint64, w string, pkt []byte) uint64 {
	h = mix(h, uint64(strings.IndexAny(w, " .=")))
	h = mix(h, uint64(strings.IndexAny(w, "")))
	h = mix(h, uint64(strings.IndexAny("mode=fast", "=")))
	h = mix(h, uint64(bytes.IndexAny(pkt[40:56], "\x00a")))
	h = mix(h, b2u(strings.ContainsAny(w, "xyz"))|b2u(bytes.ContainsAny(pkt[8:24], "GP"))<<1)
	if i := strings.IndexAny(w, "aeiou"); i >= 0 {
		h = mix(h, uint64(w[i]))
	}
	return h
}

func trimSets(h uint64, w string, pkt []byte) uint64 {
	h = mix(h, ends(strings.Trim(w, " .")))
	h = mix(h, ends(strings.TrimLeft(w, "sh")))
	h = mix(h, ends(strings.TrimRight(w, "sh\n")))
	h = mix(h, ends(strings.Trim(w, "")))
	h = mix(h, ends(strings.Trim(w, "abcdefghijklmnopqrstuvwxyz")))
	h = mix(h, ends(strings.TrimRight(strings.TrimLeft(w, "G"), "T")))
	t := bytes.Trim(pkt[40:56], "\x00 ")
	h = mix(h, uint64(len(t)))
	if len(t) > 0 {
		h = mix(h, uint64(t[0])<<8|uint64(t[len(t)-1]))
	}
	h = mix(h, uint64(len(bytes.TrimRight(pkt[8:24], "\x00")))<<8|uint64(len(bytes.TrimLeft(pkt[8:24], "GPH"))))
	return h
}
