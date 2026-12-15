//go:build bpf

package kernelgen

import "github.com/miekg/bpf/bpf"

var (
	Runs       uint64
	Pid, Tgid  int32
	ParentTgid int32
	StartStack uint64
	Comm       [16]byte
)

//bpf:raw_tracepoint sys_enter
func Run(ctx *bpf.RawTracepoint) int {
	task := bpf.CurrentTask[TaskStruct]()
	Pid = task.Pid
	Tgid = task.Tgid
	Comm = task.Comm
	ParentTgid = task.RealParent.Tgid
	StartStack = task.Mm.StartStack // through a pointer to a second struct
	Runs++
	return 0
}
