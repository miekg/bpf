//go:build bpf

package main

import (
	"sync/atomic"

	"github.com/miekg/bpf"
)

// task lists the fields of the kernel's task_struct used below. Their
// offsets are taken from the running kernel when the program is loaded.
//
// go2bpf writes the struct, from the type information of the kernel it runs
// on, with
//
//	go2bpf -kernel task_struct:tgid,real_parent
//
// as TaskStruct, which is task here.
//
//bpf:kernel task_struct
type task struct {
	Tgid       int32
	RealParent *task
}

var (
	execs  = make(map[uint32]uint64, 4096) // executions per uid
	events = make(chan Event, 1024)

	total uint64 // every execve seen
	lost  uint64 // events dropped because userland was too slow
	quiet bool   // set by userland: count only, send no events
)

//bpf:tracepoint syscalls/sys_enter_execve
func execve(ctx *bpf.SyscallEnter) int {
	atomic.AddUint64(&total, 1)
	uid := uint32(bpf.GetCurrentUidGid())
	execs[uid]++
	if quiet {
		return 0
	}

	var ev Event
	ev.Pid = uint32(bpf.GetCurrentPidTgid() >> 32)
	ev.PPid = uint32(bpf.CurrentTask[task]().RealParent.Tgid)
	ev.Uid = uid
	bpf.GetCurrentComm(&ev.Comm)
	bpf.ProbeReadUserStr(&ev.File, ctx.Args[0])
	select {
	case events <- ev:
	default:
		atomic.AddUint64(&lost, 1)
	}
	return 0
}
