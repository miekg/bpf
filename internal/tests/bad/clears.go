package bad

import (
	"cmp"

	"github.com/miekg/bpf"
)

//bpf:array
var slots = make(map[uint32]uint64, 4)

// Clears: what the builtin clear and package cmp do not take.
//
//bpf:xdp
func Clears(ctx *bpf.XDP) int {
	clear(slots)
	label := "a"
	if ctx.IngressIfindex > 3 {
		label = "b"
	}
	return len(cmp.Or("", label))
}
