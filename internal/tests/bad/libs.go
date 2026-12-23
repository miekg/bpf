package bad

import (
	"github.com/miekg/bpf"
	"github.com/miekg/bpf/internal/tests/bad/lib"
)

// Library: a function of another package comes along, its variables do not.
//
//bpf:xdp
func Library(ctx *bpf.XDP) uint32 { return lib.Twice(uint32(lib.Count())) }
