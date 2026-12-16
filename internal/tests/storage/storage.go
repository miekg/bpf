// Package storage keeps data with kernel objects: a map whose key is a
// task holds one value for each task, which the kernel frees with the task.
package storage

import (
	"strings"

	"github.com/miekg/bpf/bpf"
)

//bpf:kernel task_struct
type Task struct {
	Tgid       int32
	Comm       [16]byte
	RealParent *Task
	Leader     *Task `bpf:"group_leader"`
	Cgroups    *CSSSet
}

//bpf:kernel css_set
type CSSSet struct {
	Dfl *Cgroup `bpf:"dfl_cgrp"` // the task's cgroup in the v2 hierarchy
}

//bpf:kernel cgroup
type Cgroup struct {
	Level int32
}

// State is what is remembered about a task.
type State struct {
	Calls uint64
	First int64
	Name  [16]byte
}

var (
	states = map[*Task]*State{} // by pointer
	counts = map[*Task]uint64{} // by value
	seen   = make(map[*Task]bool, 8)
	groups = map[*Cgroup]uint64{} // kept with a cgroup

	Target  uint32
	Forget  uint32
	Named   uint64 // calls made by a task whose name starts with Prefix
	Parents uint64
)

const prefix = "compiler"

//bpf:tp_btf sys_enter
func Enter(ctx *bpf.Tracing) int {
	task := bpf.CurrentTask[Task]()
	if uint32(task.Tgid) != Target {
		return 0
	}
	// Everything is kept with the thread that started the process, which
	// is the one userland can name.
	task = task.Leader

	s := states[task]
	if s == nil {
		states[task] = &State{First: int64(ctx.Args[1]), Name: task.Comm}
		if s = states[task]; s == nil {
			return 0
		}
	}
	s.Calls++
	if strings.HasPrefix(bpf.CString(s.Name[:]), prefix) {
		Named++
	}

	groups[task.Cgroups.Dfl]++
	counts[task] += 2
	if n, ok := counts[task]; ok && n == 2 {
		seen[task] = true
	}
	if _, ok := seen[task.RealParent]; ok {
		Parents++
	}
	if Forget != 0 {
		delete(counts, task)
		delete(seen, task)
	}
	return 0
}
