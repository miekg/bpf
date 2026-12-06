// Package fentry attaches to the entry and the return of a kernel function.
package fentry

import "github.com/miekg/bpf/bpf"

//bpf:kernel open_how
type OpenHow struct {
	Flags uint64
	Mode  uint64
}

var (
	Target uint32 // process to watch; set by userland

	Opens       uint64
	Flags, Mode uint64
	Dfd         int32

	Returns uint64
	Result  int64
)

const testMode = 0o640 // the mode the test opens its file with

// Open runs when a file is opened:
// long do_sys_openat2(int dfd, const char __user *filename, struct open_how *how)
//
//bpf:fentry do_sys_openat2
func Open(ctx *bpf.Tracing) int {
	if uint32(bpf.GetCurrentPidTgid()>>32) != Target {
		return 0
	}
	how := bpf.Arg[OpenHow](ctx, 2)
	if how.Mode != testMode {
		return 0
	}
	Flags = how.Flags
	Mode = how.Mode
	Dfd = int32(ctx.Args[0])
	Opens++
	return 0
}

// Opened runs when the same function returns; its result follows the three
// arguments.
//
//bpf:fexit do_sys_openat2
func Opened(ctx *bpf.Tracing) int {
	if uint32(bpf.GetCurrentPidTgid()>>32) != Target {
		return 0
	}
	if bpf.Arg[OpenHow](ctx, 2).Mode != testMode {
		return 0
	}
	Result = int64(ctx.Args[3])
	Returns++
	return 0
}
