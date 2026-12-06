// Package kprobe checks that kprobe programs pass the verifier.
package kprobe

import (
	"math/rand/v2"

	"github.com/miekg/bpf/bpf"
)

type Open struct {
	Pid   uint32
	Flags uint32
	Name  [32]byte
}

var (
	opens  = make(map[uint32]*Open, 128)
	failed = make(map[int64]uint64, 64)
)

//bpf:kprobe do_sys_openat2
func enter(ctx *bpf.Regs) int {
	if rand.Uint32()%4 != 0 {
		return 0 // sample one call in four
	}
	pid := uint32(bpf.GetCurrentPidTgid() >> 32)
	o := Open{Pid: pid, Flags: uint32(ctx.Dx)}
	bpf.ProbeReadUserStr(&o.Name, ctx.Si)
	opens[pid] = &o
	return 0
}

//bpf:kretprobe do_sys_openat2
func exit(ctx *bpf.Regs) int {
	// Helpers for tracing programs; here they only need to pass the
	// verifier.
	if bpf.GetCurrentCgroupID() == 1 && bpf.GetCurrentAncestorCgroupID(1) == 1 {
		return bpf.SendSignal(0)
	}
	pid := uint32(bpf.GetCurrentPidTgid() >> 32)
	if o := opens[pid]; o != nil {
		if ret := int64(ctx.Ax); ret < 0 {
			failed[ret]++
		}
		delete(opens, pid)
	}
	return 0
}
