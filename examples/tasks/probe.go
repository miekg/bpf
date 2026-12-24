//go:build bpf

package main

import "github.com/miekg/bpf"

// task lists the fields of the kernel's task_struct used below.
//
// go2bpf writes the struct, from the type information of the kernel it runs
// on, with
//
//	go2bpf -kernel task_struct:pid,tgid,comm,real_parent,nvcsw,nivcsw
//
// as TaskStruct, which is task here.
//
//bpf:kernel task_struct
type task struct {
	Pid        int32
	Tgid       int32
	Comm       [16]byte
	RealParent *task
	Nvcsw      uint64
	Nivcsw     uint64
}

var threads bool // set by userland: every thread, not only every process

// An iterator program runs when userland reads from it: once for every
// task the kernel has, and once more at the end with no task. What it
// writes is what the reader gets.
//
//bpf:iter task
func tasks(ctx *bpf.Tracing) int {
	t := bpf.Arg[task](ctx, 1)
	if t == nil {
		return 0
	}
	if !threads && t.Pid != t.Tgid {
		return 0
	}
	rec := Task{
		Pid:         t.Pid,
		Tgid:        t.Tgid,
		PPid:        t.RealParent.Tgid,
		Comm:        t.Comm,
		Voluntary:   t.Nvcsw,
		Involuntary: t.Nivcsw,
	}
	bpf.SeqWrite(ctx, &rec)
	return 0
}
