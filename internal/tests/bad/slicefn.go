package bad

import (
	"slices"

	"github.com/miekg/bpf"
)

type pair struct{ a, b uint32 }

// SliceFuncs: package slices on what is not a slice of integers.
//
//bpf:xdp
func SliceFuncs(ctx *bpf.XDP) int {
	var ps [4]pair
	ps[0].a = ctx.IngressIfindex
	slices.Reverse(ps[:])
	return slices.Index(ps[:], pair{1, 2})
}
