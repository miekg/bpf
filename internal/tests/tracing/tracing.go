// Package tracing exercises tp_btf programs. There the verifier
// knows the type of kernel pointers, so struct fields are read with plain
// load instructions instead of bpf_probe_read_kernel.
package tracing

import "github.com/miekg/bpf/bpf"

//bpf:kernel task_struct
type Task struct {
	Pid        int32
	Tgid       int32
	Comm       [16]byte
	RealParent *Task
}

var (
	Target uint32 // process to watch; set by userland

	Enters     uint64
	Pid, Tgid  int32
	ParentTgid int32
	Comm       [16]byte

	Execs      uint64
	ExecPid    int32
	ExecOldPid int32
)

// Enter runs on every system call.
//
//bpf:tp_btf sys_enter
func Enter(ctx *bpf.Tracing) int {
	task := bpf.CurrentTask[Task]()
	if uint32(task.Tgid) != Target {
		return 0
	}
	Pid = task.Pid
	Tgid = task.Tgid
	ParentTgid = task.RealParent.Tgid // two loads, no helper call
	Comm = task.Comm                  // arrays still go through the helper
	Enters++
	return 0
}

// Exec runs when a process calls execve:
// sched_process_exec(struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
//
//bpf:tp_btf sched_process_exec
func Exec(ctx *bpf.Tracing) int {
	p := bpf.Arg[Task](ctx, 0) // a typed pointer argument
	if uint32(p.RealParent.Tgid) != Target {
		return 0
	}
	ExecPid = p.Tgid
	ExecOldPid = int32(ctx.Args[1]) // an integer argument
	Execs++
	return 0
}
