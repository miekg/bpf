//go:build bpf

package main

import (
	"sync/atomic"

	"github.com/miekg/bpf"
)

// task lists the fields of the kernel's task_struct used below.
//
// go2bpf writes the struct, from the type information of the kernel it runs
// on, with
//
//	go2bpf -kernel task_struct:tgid,comm
//
// as TaskStruct, which is task here.
//
//bpf:kernel task_struct
type task struct {
	Tgid int32
	Comm [16]byte
}

var (
	// System calls per process. Every CPU has its own counters, so the
	// increment below needs no atomics and never loses a count.
	//
	//bpf:percpu
	calls = make(map[uint32]*Stat, 8192)

	total  uint64 // all system calls seen
	ignore uint32 // a process to leave out; userland sets it to itself
)

// The tracepoint is sys_enter(struct pt_regs *regs, long id). As a tp_btf
// program the verifier knows the type of the current task, so reading
// task.Tgid is a single load instruction.
//
//bpf:tp_btf sys_enter
func enter(ctx *bpf.Tracing) int {
	t := bpf.CurrentTask[task]()
	pid := uint32(t.Tgid)
	if pid == ignore {
		return 0
	}
	atomic.AddUint64(&total, 1)

	if s := calls[pid]; s != nil {
		s.Calls++
		return 0
	}
	calls[pid] = &Stat{Calls: 1, Comm: t.Comm}
	return 0
}
