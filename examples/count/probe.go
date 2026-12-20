//go:build bpf

package main

import "github.com/miekg/bpf/bpf"

// A Go map is a BPF hash map.
var calls = make(map[uint32]uint64, 8192)

//bpf:tracepoint raw_syscalls/sys_enter
func enter(ctx *bpf.SyscallEnter) int {
	pid := uint32(bpf.GetCurrentPidTgid() >> 32)
	calls[pid]++
	return 0
}
