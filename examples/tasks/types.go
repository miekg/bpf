package main

// Task is what the kernel side writes for every task it is shown. It is
// declared in a file without a build tag because both sides use it.
type Task struct {
	Pid, Tgid, PPid int32
	Comm            [16]byte
	Voluntary       uint64 // context switches because the task waited
	Involuntary     uint64 // context switches because it was taken off the CPU
}
