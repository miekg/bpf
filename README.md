# (e)BPF in _pure_ Go

> eBPF in C? What am I, a farmer?

See [the website](https://miekg.github.io/bpf/) also.

Write the kernel side of an eBPF program in Go. `go2bpf` compiles it straight to eBPF instructions.
There is no C, no LLVM, nor clang. You need "go generate" and "go build".

You write a subset of Go, together with bpf annotations (ala build tags) and generate the eBPF program and
userland side (package `rt`). This loads the bpf program and communicates with the kernel.

In kernel lands you are restricted in what Go code you can use, basically:

- Anything the returns a new strings or slice.
- Interfaces.
- Floating point.
- Anything waiting or spawning goroutines.
- Recursive code.

> Disclaimer: this was LLM generated, and I'm trying to work out how useful it is and what can be removed and
> or added. See generated docs/README-dev.md for more information. I tried doing this my self last year, and
> even though I know a few things, writing a compiler and outputting an ELF object that could be loaded by bpf
> was beyond my ability - at least I got stuck doing so.

Difference between the Python/C way of doing things, here is `hello.py` and `hello.go` side by side:

```
Python                                          |  Go
-----------------------------------------------------------------------------------------
#!/usr/bin/env python3                          | //go:build bpf
from bcc import BPF                             |
import sys                                      | package main
                                                |
program = r"""                                  | import "github.com/miekg/bpf/bpf"
int hello(void *ctx) {                          |
    bpf_trace_printk("Hello World!");           | // Hello runs every time a process calls clone(2).
    return 0;                                   | //
}                                               | //bpf:tracepoint syscalls/sys_enter_clone
"""                                             | func Hello(ctx *bpf.SyscallEnter) int {
                                                |    bpf.Printf("Hello, World!")
b = BPF(text=program)                           |    return 0
syscall = b.get_syscall_fnname("execve")        | }
b.attach_kprobe(event=syscall, fn_name="hello") |
                                                |
try:                                            |
    b.trace_print()                             |
except KeyboardInterrupt:                       |
    sys.exit(0)                                 |
```

And note that in the Python version you are forced to write C (see above). And the loader is also Go (not
shown), so you don't need to depend on `bcc` either.

And see the write up on [my bpf series](https://miek.nl/tags/bpf/).

Examples in `examples/`, for instance, `examples/execsnoop`:

The kernel side is:

```go
//go:build bpf

package main

import (
	"sync/atomic"

	"github.com/miekg/bpf/bpf"
)

// task lists the fields of the kernel's task_struct used below. Their
// offsets are taken from the running kernel when the program is loaded.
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
```

In examples/execsnoop:

```sh
% go generate
go2bpf: wrote zbpf.go (1 programs, 2 maps)
% CGO_ENABLED=0 go build
% sudo ./execsnoop
```

Here `go2bpf` generates Go code that uses cilium, the pipeline is: `go/types` → `go/ssa` → `cilium/ebpf/asm`.
Then `go build` builds everything and creates a single executable that you can run and does it all.

Why not?

- Plain [Go](https://go.dev)? Too big, has runtime, and doesn't (as of now) has eBPF as a target.
- [TinyGo](https://tinygo.org])? This [exists](https://pkg.go.dev/github.com/kyleseneker/tinybpf), as TinyGo (just
  like normal Go) adds a runtime, _tinybpf_ takes care of removing that again. Also LLVM included.
