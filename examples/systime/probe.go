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
//	go2bpf -kernel task_struct:group_leader
//
// as TaskStruct with a field GroupLeader. Here they are task and Leader, and
// the tag says that Leader is the kernel's group_leader.
//
//bpf:kernel task_struct
type task struct {
	Leader *task `bpf:"group_leader"` // the thread that started the process
}

// A map with a kernel object as its key keeps its values with the objects:
// the kernel stores one with each task that was given one, and frees it when
// the task exits. There is no size to choose and nothing to clean up.
var (
	// When each thread entered the kernel. To the kernel a thread is a
	// task.
	entered = map[*task]uint64{}

	// Calls and time per process, kept with the thread that started it.
	usage = map[*task]*Usage{}
)

//bpf:tp_btf sys_enter
func enter(ctx *bpf.Tracing) int {
	entered[bpf.CurrentTask[task]()] = bpf.KtimeGetNs()
	return 0
}

//bpf:tp_btf sys_exit
func exit(ctx *bpf.Tracing) int {
	t := bpf.CurrentTask[task]()
	start := entered[t]
	if start == 0 {
		return 0 // the call started before the program was attached
	}
	entered[t] = 0

	u := usage[t.Leader]
	if u == nil {
		usage[t.Leader] = &Usage{}
		if u = usage[t.Leader]; u == nil {
			return 0
		}
	}
	// Threads of one process run on different CPUs at the same time.
	atomic.AddUint64(&u.Calls, 1)
	atomic.AddUint64(&u.Ns, bpf.KtimeGetNs()-start)
	return 0
}
