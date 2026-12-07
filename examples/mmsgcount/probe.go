//go:build bpf

package main

import "github.com/miekg/bpf/bpf"

var (
	// How often each call returned each result. Every CPU has its own
	// counters, so the increment below never loses a count.
	//
	//bpf:percpu
	results = make(map[Key]uint64, 4096)

	only uint32 // when not zero, the one process to look at
)

func count(call uint32, ret int64) {
	if only != 0 && uint32(bpf.GetCurrentPidTgid()>>32) != only {
		return
	}
	results[Key{Call: call, Result: int32(ret)}]++
}

// recvmmsg(2) and sendmmsg(2) return the number of messages they handled,
// which is all that is needed here, so the programs sit on the exit of
// the system calls.

//bpf:tracepoint syscalls/sys_exit_recvmmsg
func recv(ctx *bpf.SyscallExit) int {
	count(Recvmmsg, ctx.Ret)
	return 0
}

//bpf:tracepoint syscalls/sys_exit_sendmmsg
func send(ctx *bpf.SyscallExit) int {
	count(Sendmmsg, ctx.Ret)
	return 0
}
