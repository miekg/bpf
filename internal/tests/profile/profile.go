// Package profile is a sampling profiler: it runs on a timer on every CPU
// and records what was running.
package profile

import (
	"sync/atomic"

	"github.com/miekg/bpf/bpf"
)

var (
	Target  uint32 // process to profile; set by userland
	Samples uint64 // every sample, of any process
	Stacks  = bpf.NewStackMap(1024)
	Counts  = make(map[int64]uint64, 1024) // samples per user stack of Target
)

//bpf:perf_event
func Sample(ctx *bpf.PerfEvent) int {
	atomic.AddUint64(&Samples, 1)
	if uint32(bpf.GetCurrentPidTgid()>>32) != Target {
		return 0
	}
	if id := bpf.StackID(ctx, &Stacks, bpf.UserStack); id >= 0 {
		Counts[id]++
	}
	return 0
}
