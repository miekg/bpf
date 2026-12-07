//go:build bpf

package main

import "github.com/miekg/bpf/bpf"

// Hello runs every time a process calls clone(2).
//
//bpf:tracepoint syscalls/sys_enter_clone
func Hello(ctx *bpf.SyscallEnter) int {
	bpf.Printf("Hello, World!")
	return 0
}
