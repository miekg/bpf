package bad

import (
	"time"

	"github.com/miekg/bpf"
)

var late uint32

func idle() { late++ }

// TimerTP: the kernel has no timers for a tracepoint.
//
//bpf:tracepoint syscalls/sys_enter_close
func TimerTP(ctx *bpf.SyscallEnter) int {
	time.AfterFunc(time.Second, idle)
	return 0
}

func halt(t *time.Timer) bool { return t.Stop() }

// TimerXDP: a function that uses a variable of the program, and a timer
// that is stopped somewhere else.
//
//bpf:xdp
func TimerXDP(ctx *bpf.XDP) int {
	n := ctx.IngressIfindex
	time.AfterFunc(time.Second, func() { late += n })
	if halt(time.AfterFunc(time.Minute, idle)) {
		return 1
	}
	return 0
}
