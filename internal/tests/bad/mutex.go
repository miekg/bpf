package bad

import (
	"sync"

	"github.com/miekg/bpf"
)

type guarded struct {
	mu sync.Mutex
	n  uint64
}

var (
	guards = make(map[uint32]*guarded, 8)

	//bpf:lru
	recent = make(map[uint32]*guarded, 8)

	alone guarded
)

// Locks: what a sync.Mutex cannot be used for.
//
//bpf:xdp
func Locks(ctx *bpf.XDP) int {
	alone.mu.Lock()
	alone.mu.Unlock()
	g := guards[1]
	if g == nil {
		return 0
	}
	g.mu.Lock()
	g.n += uint64(bpf.KtimeGetNs())
	if g.n > 10 {
		return 1
	}
	g.mu.Unlock()
	if r := recent[2]; r != nil {
		return int(r.n)
	}
	return 2
}
