// Package kernel reads kernel structs. Field offsets are not compiled in:
// they come from the running kernel when the program is loaded.
package kernel

import "github.com/miekg/bpf/bpf"

// Task lists the fields of the kernel's task_struct that this program uses.
//
//bpf:kernel task_struct
type Task struct {
	Pid        int32 // matched to "pid"
	ProcessID  int32 `bpf:"tgid"`
	Comm       [16]byte
	RealParent *Task // matched to "real_parent"
}

var (
	Runs       uint64
	Pid, Tgid  int32
	ParentTgid int32
	Comm       [16]byte
	Initial    uint8
)

//bpf:raw_tracepoint sys_enter
func Run(ctx *bpf.RawTracepoint) int {
	task := bpf.CurrentTask[Task]()
	Pid = task.Pid
	Tgid = task.ProcessID
	Comm = task.Comm
	Initial = task.Comm[0]
	ParentTgid = task.RealParent.ProcessID
	Runs++
	return 0
}
