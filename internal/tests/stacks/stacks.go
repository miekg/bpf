// Package stacks records a kernel stack trace.
package stacks

import "github.com/miekg/bpf/bpf"

var (
	Stacks = bpf.NewStackMap(64)
	Counts = make(map[int64]uint64, 64) // how often each stack was seen
	Last   int64
)

//bpf:raw_tracepoint sys_enter
func Run(ctx *bpf.RawTracepoint) int {
	id := bpf.StackID(ctx, &Stacks, 0)
	Last = id
	if id >= 0 {
		Counts[id]++
	}
	return 0
}
