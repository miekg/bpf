# The go2bpf manual

go2bpf compiles a subset of Go to eBPF. You write the kernel side of a program as ordinary Go, in the same
package as the userland code that loads it. There is no C, no clang and no LLVM.

This manual describes what you can write, how each Go construct behaves once it runs in the kernel, and where
that behaviour differs from Go.

Contents:

1. [Getting started](#1-getting-started)
2. [Program types](#2-program-types)
3. [Data: maps, channels and variables](#3-data-maps-channels-and-variables)
4. [Packets](#4-packets)
5. [Kernel structs](#5-kernel-structs)
6. [The Go subset](#6-the-go-subset)
7. [Where behaviour differs from Go](#7-where-behaviour-differs-from-go)
8. [Debugging](#8-debugging)
9. [Reference](#9-reference)

## 1. Getting started

### The shape of a package

A go2bpf package has kernel code and userland code side by side, separated by the `bpf` build tag:

| File       | Build tag         | Contents                                             |
| ---------- | ----------------- | ---------------------------------------------------- |
| `probe.go` | `//go:build bpf`  | the kernel side: maps, channels, variables, programs |
| `types.go` | none              | types both sides use                                 |
| `main.go`  | `//go:build !bpf` | your userland code                                   |
| `zbpf.go`  | `//go:build !bpf` | generated: loads and attaches the kernel side        |

The file names are free; the tags matter. Types that travel between kernel and userland (map keys and values,
channel elements) must be declared in a file without a tag, so that both sides see the same declaration.

### A complete example

`types.go`:

```go
package main

type Event struct {
	Pid  uint32
	Comm [16]byte
}
```

`probe.go`:

```go
//go:build bpf

package main

import "github.com/miekg/bpf"

var (
	execs  = make(map[uint32]uint64, 4096) // executions per uid
	events = make(chan Event, 1024)
)

//bpf:tracepoint syscalls/sys_enter_execve
func execve(ctx *bpf.SyscallEnter) int {
	uid := uint32(bpf.GetCurrentUidGid())
	execs[uid]++

	var ev Event
	ev.Pid = uint32(bpf.GetCurrentPidTgid() >> 32)
	bpf.GetCurrentComm(&ev.Comm)
	events <- ev
	return 0
}
```

`main.go`:

```go
//go:build !bpf

package main

//go:generate go run github.com/miekg/bpf/cmd/go2bpf

import (
	"fmt"
	"log"
)

func main() {
	objs, err := Load() // loads maps and programs; the verifier runs here
	if err != nil {
		log.Fatalf("%+v", err)
	}
	defer objs.Close()

	if err := objs.Attach(); err != nil { // the directive says where
		log.Fatal(err)
	}

	for ev := range objs.Events {
		fmt.Println(ev.Pid, string(ev.Comm[:]))
	}
}
```

Build and run:

```
go generate ./...     # runs go2bpf, writes zbpf.go
go build && sudo ./yourprogram
```

### What gets generated

`zbpf.go` contains the compiled programs as cilium/ebpf assembly, with each Go source line as a comment above
its instructions, and:

- `Load() (*Objects, error)` loads everything into the kernel.
- `Objects` has one field per kernel-side map, channel, variable and program, named after it with the first
  letter capitalised.
- `Objects.Attach()` attaches every program whose directive already says where it goes: tracepoints, kernel
  functions, security hooks, kprobes, and the others whose method in section 2 is `AttachX()` without
  parameters. In a package with twenty such programs this is the one call to make. It stops at the first
  program that cannot be attached and says which.
- An `AttachX` method for each program `x`, for attaching one at a time, and for the programs that have to
  be told where: an XDP program an interface, a cgroup program a cgroup, a socket filter a socket. Its
  parameters depend on the program type; see section 2. Close the returned link to detach.
- `Objects.Close()` detaches what `Attach` attached and unloads everything.

Regenerate after every change to the kernel side.

### The command

```
go2bpf [-o file] [-elf file] [-dump] [dir]
go2bpf -kernel [-o file] [-pkg name] [-btf file] struct[:field,field...] ...
go2bpf -directives
```

`-dump` prints the maps, variables, kernel field relocations and the assembly of every program instead of
writing the file.

`-kernel` writes Go declarations of kernel structs instead of compiling anything; see section 5.

`-directives` prints every `//bpf:` directive there is: what it goes above, the context a program of that
kind takes, and the name C has for it in `SEC()`.

### An object file instead

`go2bpf -elf probe.o` writes the kernel side as an ELF object file, the kind clang makes from C, instead of
the Go file. That is for when the userland side is not Go, or not yours: libbpf and its skeletons, `bpftool`,
`ip link … xdp obj`, Aya, or cilium/ebpf's own `LoadCollectionSpec`.

```
go2bpf -elf probe.o
bpftool prog loadall probe.o /sys/fs/bpf/probe      # load and pin
bpftool gen skeleton probe.o > probe.skel.h         # for a userland in C
```

Everything in the package is in it, under the names it has in Go:

- **Programs** by function name, each in the section libbpf expects for its kind (`xdp`, `tc`,
  `tracepoint/syscalls/sys_enter_execve`, `fentry/vfs_read`, `lsm.s/file_open`, `iter/task`, …), so libbpf
  knows their type and where they attach without being told.
- **Maps** by variable name, defined in `.maps` with the types of their keys and values, which is what makes
  `bpftool map dump` print fields. The slots a program array is declared with are filled in by the loader.
- **Package-level variables** are the `.data` section. libbpf makes one map of it, and a skeleton has a
  field for each variable.
- **Kernel structs and kernel functions** are CO-RE relocations and typed external symbols: the loader finds
  each field and function in the kernel it loads into, as it does for C.
- Source lines, so the verifier quotes Go in its log.

What is not in it is everything the generated Go file does for you: typed maps and variables, the channel
that reads a ring buffer, `Attach` methods. The loader's own ways replace them.

With `-elf`, go2bpf looks at the type information of the kernel it runs on (or of the file given with
`-btf`), only to get right what a Go declaration cannot say: that a field or a parameter is an enum, which in
Go is just a `uint32`, and a loader is particular about that. Without it the object file is still written,
from the Go declarations alone.

## 2. Program types

A program is a plain function with a `//bpf:` directive in its doc comment. It takes one parameter, the
context, and returns an integer.

The directives are the names libbpf has for the kinds of program, what C gives to `SEC()`: `//bpf:xdp` is
`SEC("xdp")` and `//bpf:kprobe do_sys_openat2` is `SEC("kprobe/do_sys_openat2")`. There is no need to know
them by heart. The context is a type of package `bpf`, and its documentation, which an editor shows, gives
the directives that go with it; `go2bpf -directives` prints the whole list; and the compiler says which to
write when one is missing, misspelt or above the wrong thing:

```
probe.go:14:1: //bpf:xdp goes above a func(ctx *bpf.XDP) int, and shape takes a *bpf.SKB, which is the
               context of //bpf:tc, //bpf:socket_filter or //bpf:cgroup_skb
probe.go:21:1: unknown directive //bpf:xpd (did you mean //bpf:xdp?)
```

| Directive                                         | Context                                                     | Generated attach method      |
| ------------------------------------------------- | ----------------------------------------------------------- | ---------------------------- |
| `//bpf:xdp`                                       | `*bpf.XDP`                                                  | `AttachX(ifindex int)`       |
| `//bpf:tc ingress` or `egress`                    | `*bpf.SKB`                                                  | `AttachX(ifindex int)`       |
| `//bpf:cgroup_skb ingress` or `egress`            | `*bpf.SKB`                                                  | `AttachX(cgroupPath string)` |
| `//bpf:cgroup_sock_addr hook`                     | `*bpf.SockAddr`                                             | `AttachX(cgroupPath string)` |
| `//bpf:sockops`                                   | `*bpf.SockOps`                                              | `AttachX(cgroupPath string)` |
| `//bpf:socket_filter`                             | `*bpf.SKB`                                                  | `AttachX(socket)`            |
| `//bpf:sk_msg map`                                | `*bpf.SkMsg`                                                | `AttachX()`                  |
| `//bpf:sk_lookup`                                 | `*bpf.SkLookup`                                             | `AttachX()`                  |
| `//bpf:iter what`                                 | `*bpf.Tracing`                                              | `OpenX()`                    |
| `//bpf:tracepoint group/name`                     | `*bpf.SyscallEnter`, `*bpf.SyscallExit`, or your own struct | `AttachX()`                  |
| `//bpf:raw_tracepoint name`                       | `*bpf.RawTracepoint`                                        | `AttachX()`                  |
| `//bpf:tp_btf name`                               | `*bpf.Tracing`                                              | `AttachX()`                  |
| `//bpf:kprobe func`, `//bpf:kretprobe func`       | `*bpf.Regs`                                                 | `AttachX()`                  |
| `//bpf:fentry func`, `//bpf:fexit func`           | `*bpf.Tracing`                                              | `AttachX()`                  |
| `//bpf:lsm hook`                                  | `*bpf.LSM`                                                  | `AttachX()`                  |
| `//bpf:uprobe [path:]symbol`, `//bpf:uretprobe …` | `*bpf.Regs`                                                 | `AttachX(path string)`       |
| `//bpf:perf_event`                                | `*bpf.PerfEvent`                                            | `AttachX(hz int)`            |

`fentry`, `fexit`, `lsm`, `uprobe`, `uretprobe` and `iter` can be written with `.s` behind the name
(`//bpf:lsm.s file_open`) for a program that may sleep; see "Sleepable programs".

Several programs can live in one package and share its maps and variables. The licence is GPL unless a comment
`//bpf:license X` says otherwise; many helpers require GPL.

### XDP

Runs on every packet a network interface receives, before the kernel's stack. Return `bpf.XDPPass`, `XDPDrop`,
`XDPTx`, `XDPAborted`, or the result of `bpf.Redirect`.

```go
//bpf:xdp
func drop(ctx *bpf.XDP) int {
	pkt := ctx.Packet()
	if pkt[23] == 17 { // UDP
		return bpf.XDPDrop
	}
	return bpf.XDPPass
}
```

`ctx.AdjustHead(delta)` and `ctx.AdjustTail(delta)` move the start and the end of the packet, to push or pop
headers. After either call, slices from an earlier `ctx.Packet()` are invalid: call `Packet` again.

### TC

Runs on packets entering (`ingress`) or leaving (`egress`) an interface, with the full socket buffer
available. Return `bpf.TCOk` to pass or `bpf.TCShot` to drop. The program may write the packet and set
`ctx.Mark`, `Priority`, `TCIndex`, `TCClassid` and `CB`. Attaching uses tcx, which needs Linux 6.6.

### Cgroup programs

`cgroup_skb` runs on the packets of the processes in a cgroup. The packet starts at the IP header and is
read-only. Return `bpf.CgroupAllow` or `bpf.CgroupDeny`.

`cgroup_sock_addr` runs when a process in the cgroup calls `connect`, `bind` or sends a datagram. The hook is
one of `connect4`, `connect6`, `bind4`, `bind6`, `sendmsg4`, `sendmsg6`, `recvmsg4`, `recvmsg6`,
`getpeername4`, `getpeername6`, `getsockname4`, `getsockname6`. The program sees the address in `ctx.UserIP4`,
`UserIP6` and `UserPort` (network byte order) and may rewrite it.

Both attach to a cgroup v2 directory, for example `/sys/fs/cgroup`.

### Tracepoints

`//bpf:tracepoint group/name` attaches to a kernel tracepoint. The context is the tracepoint's record. For
system calls use `*bpf.SyscallEnter` (`ID`, `Args[0..5]`) and `*bpf.SyscallExit` (`ID`, `Ret`). For other
tracepoints, declare a struct that mirrors the format in `/sys/kernel/tracing/events/<group>/<name>/format`,
starting with 8 bytes of common fields.

`//bpf:raw_tracepoint name` gets the tracepoint's raw arguments in `ctx.Args`.

`//bpf:tp_btf name` is the typed form of a raw tracepoint: see [Direct loads](#direct-loads).

### Kprobes and uprobes

`//bpf:kprobe func` runs when a kernel function is entered, `kretprobe` when it returns. The context is the
CPU registers, `*bpf.Regs`, which is specific to the architecture: on amd64 the arguments are in `Di`, `Si`,
`Dx`, `Cx`, `R8`, `R9` and the result in `Ax`; on arm64 they are in `X[0]`… and the result in `X[0]`.

`//bpf:uprobe symbol` does the same for a function of a user-space program or library. The executable is given
when attaching, or in the directive as `/path/to/binary:symbol`, which `AttachX("")` then uses.

### fentry and fexit

`//bpf:fentry func` and `//bpf:fexit func` attach to a kernel function with less overhead than a kprobe, and
with typed arguments: see [Direct loads](#direct-loads). An fexit program finds the function's result after
its arguments, in `ctx.Args[n]`.

### LSM

`//bpf:lsm hook` attaches to a hook of the kernel's security framework, the places where SELinux and AppArmor
are asked whether an operation may go ahead. The program is asked too, and **its result is the answer**: 0
allows the operation, a negative errno refuses it with that error.

```go
//bpf:kernel file
type file struct {
	Inode *inode `bpf:"f_inode"`
}

//bpf:kernel inode
type inode struct {
	Ino uint64 `bpf:"i_ino"`
}

var sealed uint64 // an inode number that may not be opened; set by userland

// int file_open(struct file *file)
//
//bpf:lsm file_open
func open(ctx *bpf.LSM) int {
	if bpf.Arg[file](ctx, 0).Inode.Ino == sealed {
		return bpf.EACCES
	}
	return 0
}
```

- The hooks and their arguments are in the kernel's `include/linux/lsm_hook_defs.h`: `LSM_HOOK(int, 0,
file_open, struct file *file)` is the hook `file_open` with one argument. Arguments are read as in fentry
  programs: `bpf.Arg[T](ctx, i)` for pointers to kernel structs, `ctx.Args[i]` for integers. Kernel struct
  fields are direct loads.
- `bpf.EPERM` and `bpf.EACCES` are the usual refusals. Any errno works, as a negative number: recent kernels
  want a result between -4095 and 0, and reject a program whose result the verifier cannot bound. A few hooks return
  something other than an error (a boolean, or nothing at all); the verifier tells.
- **A panic refuses the operation**, with `EPERM`: a check that could not be finished does not let the
  operation through. In other program types a panic returns 0. Mind what that means for a hook such as
  `file_open` that every process on the machine goes through: test with the program limited to one process,
  as below.
- A program cannot allow what another security module refuses. It can only refuse more.
- Maps keyed by an inode work here; see [Maps keyed by a kernel object](#maps-keyed-by-a-kernel-object).
- The kernel must be built with `CONFIG_BPF_LSM` and have `bpf` in its list of security modules: check
  `/sys/kernel/security/lsm`, and add `lsm=…,bpf` to the kernel command line if it is missing. Without it the
  program loads and attaches, and never runs.

An LSM program that refuses too much can lock you out of the machine. While developing, have it look at one
process only, and detach it (close the link, or end the loader) to undo everything:

```go
if uint32(bpf.CurrentTask[task]().Tgid) != target {
	return 0
}
```

### Socket filters

`//bpf:socket_filter` is attached to one socket and sees every packet that socket is about to receive. It
returns how many bytes of the packet to keep: 0 drops it, `int(ctx.Len)` keeps all of it. This is what
tcpdump does with a raw socket, and it works on a UDP or TCP socket of your own just as well.

```go
//bpf:socket_filter
func onlyQueries(ctx *bpf.SKB) int {
	var flags [2]byte
	if bpf.SkbLoad(ctx, 8+2, &flags) != 0 || flags[0]&0x80 != 0 {
		return 0             // too short, or a DNS response
	}
	return int(ctx.Len)
}
```

- A socket filter has no `ctx.Packet()`: the kernel does not let it reach into the packet. `bpf.SkbLoad(ctx,
offset, &dst)` copies bytes out instead, and returns non-zero when the packet is too short.
- Where the packet starts depends on the socket: at the UDP header for a UDP socket, at the IP header for a
  raw IP socket, at the Ethernet header for a packet socket.
- `objs.AttachOnlyQueries(conn)` takes a `*net.UDPConn`, `*net.IPConn`, `*net.TCPListener` or anything else
  with a `SyscallConn` method. The program goes when the socket is closed.

### Sockops

`//bpf:sockops` runs at the events in the life of every TCP connection of the processes in a cgroup:
connecting, established, state changes, retransmissions. `ctx.Op` says which, and the rest of `bpf.SockOps`
describes the connection: addresses, ports, congestion window, round trip time, byte counts.

```go
//bpf:sockops
func conns(ctx *bpf.SockOps) int {
	switch ctx.Op {
	case bpf.SockOpsActiveEstablished, bpf.SockOpsPassiveEstablished:
		opened[key(ctx)] = bpf.KtimeGetNs()
		ctx.SetCallbacks(bpf.SockOpsStateFlag) // also tell me about state changes
	case bpf.SockOpsState:
		if ctx.Args[1] == tcpClose { … }
	case bpf.SockOpsRwndInit:
		ctx.Args[0] = 40                       // an answer: the initial receive window
	}
	return 1
}
```

- Some events are only delivered to connections that asked for them with `ctx.SetCallbacks`.
- Some events are questions; the answer goes in `ctx.Args[0]`.
- `RemotePort` is in network byte order in the upper half of the word, as the kernel has it:
  `bits.ReverseBytes32(ctx.RemotePort)` is the port. `LocalPort` is a plain number.

### Maps of sockets: sk_msg and sk_lookup

A map whose values are `*bpf.Sock` holds sockets:

```go
var conns = make(map[Conn]*bpf.Sock, 1024)

//bpf:array
var listeners = make(map[uint32]*bpf.Sock, 4)  // by number instead of by key
```

Sockets get in two ways: a sockops program puts the socket of its connection in with `conns[k] =
ctx.Sock()`, and userland puts in any socket it has with `objs.Conns.Put(k, conn)`. A program never takes a
socket out as a value; it names one by its key. Two kinds of program use such a map.

**`//bpf:sk_msg conns`** sees every message the sockets in the map `conns` send, before it reaches the
network, and returns `bpf.SkPass` or `bpf.SkDrop`. It can also hand the message to another socket in a map,
without the data going through the network stack at all: a proxy that splices two connections together in
the kernel.

```go
//bpf:sk_msg conns
func splice(ctx *bpf.SkMsg) int {
	data := ctx.Data()                 // like a packet: check len before indexing
	if len(data) > 0 && data[0] == '!' {
		return bpf.SkDrop
	}
	return bpf.MsgRedirect(ctx, conns, peerOf(ctx), bpf.Ingress)
}
```

- `bpf.MsgRedirect(ctx, m, key, flags)` returns the verdict to return: `SkPass` if there is a socket for
  the key. With `bpf.Ingress` the data lands in that socket's receive queue, as if its peer had sent it;
  with 0 that socket sends it on.
- `ctx.Data()` is the first buffer of the message and can be shorter than `ctx.Size`.
- `objs.AttachSplice()` attaches the program to the map; close what it returns to detach.
- On the kernel this was tested with (6.18), a socket whose message was dropped has everything it sends
  afterwards refused too, without the program being asked again.

**`//bpf:sk_lookup`** runs when the kernel looks for the socket that gets a new TCP connection or a UDP
datagram, and can pick one itself, whatever that socket is bound to: one listener for a thousand ports, or
for a whole prefix.

```go
//bpf:sk_lookup
func steer(ctx *bpf.SkLookup) int {
	if ctx.Protocol == 6 && ctx.LocalPort >= 8000 && ctx.LocalPort < 9000 {
		bpf.SkAssign(ctx, listeners, 0, 0)
	}
	return bpf.SkPass    // with nothing picked, the kernel looks as it always does
}
```

- `bpf.SkAssign(ctx, m, key, flags)` picks the socket stored for the key and returns 0, or a negative error:
  -2 when there is none, others when the socket does not fit (another protocol, say).
- `objs.AttachSteer()` attaches the program to the network namespace of the process.
- Go's `net.Listen` makes multipath TCP listeners by default since Go 1.24, and the kernel does not take
  those in a map of sockets (`operation not supported`). Use a `net.ListenConfig` with
  `SetMultipathTCP(false)`.

### Iterators

`//bpf:iter task` is a program that userland _reads from_. Each read runs the program over the next tasks
the kernel has, and what the program writes is what the reader gets: a `/proc` file of your own design. The
kinds the kernel offers include `task`, `task_file`, `task_vma`, `bpf_map`, `bpf_prog`, `tcp`, `udp` and
`ksym`.

```go
//bpf:kernel task_struct
type task struct {
	Pid, Tgid int32
	Comm      [16]byte
}

//bpf:iter task
func tasks(ctx *bpf.Tracing) int {
	t := bpf.Arg[task](ctx, 1)
	if t == nil {
		return 0             // the call after the last task
	}
	rec := Task{Pid: t.Pid, Tgid: t.Tgid, Comm: t.Comm}
	bpf.SeqWrite(ctx, &rec)
	return 0
}
```

- Argument 1 is the object; kinds with more to say have further arguments (`task_file`: the descriptor
  number and the file). The kernel calls the program once more at the end with nil, which must be checked
  for.
- `bpf.SeqWrite(ctx, &v)` writes the bytes of a value, `bpf.SeqPrintf(ctx, format, values…)` text, with
  the verbs of `bpf.Printf` and up to twelve values. `bpf.SeqNum(ctx)` counts the objects so far: 0 is where
  a header goes.
- Userland: `r, err := objs.OpenTasks()` gives an `io.ReadCloser`. Read text as it comes, and records with
  `for rec := range rt.Records[Task](r, &err)`. Every `Open` is a new run.
- Needs Linux 5.8.

### Sleepable programs

A BPF program normally cannot wait for anything. A program whose directive ends in `.s` can: `//bpf:lsm.s
file_open`, `//bpf:fentry.s`, `//bpf:fexit.s`, `//bpf:uprobe.s`, `//bpf:uretprobe.s`, `//bpf:iter.s`. What
that buys is `bpf.CopyFromUser(&dst, addr)`, which reads user memory even when it has to be paged in first,
where `bpf.ProbeReadUser` fails; that matters for reading a path or an argument reliably in a security hook.

The kernel only allows it where the code the program is attached to may sleep itself: for `lsm` that is a
list of hooks (`file_open`, `bprm_check_security`, `mmap_file` and most others that run in the context of a
system call), and for `fentry` and `fexit` the functions the kernel has marked. It says so when the program
is loaded.

### Perf events

`//bpf:perf_event` runs each time a perf event fires. `AttachX(hz)` opens a CPU clock event on every CPU at
that frequency, which makes the program a sampling profiler. Record what was running with `bpf.StackID`:

```go
var (
	stacks = bpf.NewStackMap(4096)
	counts = make(map[int64]uint64, 4096)
)

//bpf:perf_event
func sample(ctx *bpf.PerfEvent) int {
	if id := bpf.StackID(ctx, &stacks, bpf.UserStack); id >= 0 {
		counts[id]++
	}
	return 0
}
```

## 3. Data: maps, channels and variables

Everything the kernel side shares with userland is a package-level variable.

### Maps

```go
var counts = make(map[uint32]uint64, 4096)
```

A package-level map becomes a BPF hash map with the given number of entries (1024 if you leave it out). Keys
and values are integers, bools, arrays and structs of those. In kernel code:

| Go                    | Behaviour                                          |
| --------------------- | -------------------------------------------------- |
| `v := m[k]`           | the value, or the zero value if the key is missing |
| `v, ok := m[k]`       | as in Go                                           |
| `m[k] = v`            | insert or replace                                  |
| `m[k]++`, `m[k] += n` | a lookup followed by an update                     |
| `delete(m, k)`        | remove                                             |
| `clear(m)`            | remove every entry (not on `//bpf:array` maps)     |

Declare the map as `map[K]*V` to work on values in place:

```go
var stats = make(map[uint32]*Stat, 1024)

if s := stats[pid]; s != nil {
	s.Calls++                       // changes the value in the map
} else {
	stats[pid] = &Stat{Calls: 1}    // copies the struct into the map
}
```

A lookup returns a pointer into the map or nil, and the nil check is required, as it is by the verifier.

Userland gets `objs.Counts`, an `*rt.Map[K, V]`:

```go
v, ok := objs.Counts.Get(k)
err := objs.Counts.Put(k, v)
err = objs.Counts.Delete(k)
for k, v := range objs.Counts.All() { … }
```

For a `map[K]*V`, the userland type is `rt.Map[K, V]`.

### A lock in a map value

Programs run on every CPU at once, and `m[k].n++` on a shared map can lose a count. For one number
`sync/atomic` is the answer. For values that have to change together, put a `sync.Mutex` in the value: it
is the kernel's spin lock.

```go
type Stat struct {
	mu      sync.Mutex
	Packets uint64
	Bytes   uint64
}

var flows = make(map[uint32]*Stat, 1024)

s := flows[key]
if s == nil {
	flows[key] = &Stat{Packets: 1, Bytes: n}
	return bpf.XDPPass
}
s.mu.Lock()
s.Packets++
s.Bytes += n
s.mu.Unlock()
```

The kernel is strict about what happens while the lock is held, and the compiler checks it:

- **Nothing is called.** No map lookup or update, no helper of package `bpf`, no function of your own, no
  `range` loop: only code that stays in the program, such as arithmetic on the fields. Look things up
  before `Lock`.
- **The lock is given back on every path.** A `return` between `Lock` and `Unlock` is a compile error;
  `defer s.mu.Unlock()` works and covers them all. A panic under the lock, an index out of range for
  example, gives the lock back before the program ends.
- **One lock at a time**, and not in a `range` over a map.
- **Only in a map value**, reached through the pointer a lookup gives, in a plain map or a `//bpf:array` map.
  Not in a variable, and not in a per-CPU or LRU map.
- **The value is not copied whole in the kernel**: `v := *s` reads the lock, which the kernel refuses. Read
  the fields.

The lock is between the programs in the kernel. Userland does not take it: `objs.Flows.Get(k)` copies the
value as it is at that moment, with a mutex in it that is not locked.

### Going through a map in the kernel

`range` over a map works in the kernel too:

```go
var flows = make(map[Flow]*Stat, 4096)

//bpf:xdp
func count(ctx *bpf.XDP) uint32 {
	idle, now := 0, bpf.KtimeGetNs()
	for flow, s := range flows {
		if now-s.Last > timeout {
			delete(flows, flow)        // deleting the entry you are at is fine
			idle++
			continue
		}
		s.Age++                        // s points into the map
	}
	…
}
```

The kernel does this by calling a function for each entry, so the compiler turns the body of the loop into
one. From inside, it does not show: the body reads and writes the variables around it, and `break`,
`continue` (with labels too), `return` and panics do what they do in any loop.

- With `map[K]*V` the value is a pointer to the entry, as with a lookup, so the loop can change it. With
  `map[K]V` it is a copy.
- It works for hash maps (plain, `//bpf:lru`, `//bpf:percpu`) and `//bpf:array` maps. A `//bpf:percpu` map
  gives the values of the CPU the program runs on. Not for `//bpf:lpm` maps, maps keyed by a kernel object,
  or channels.
- The order is the kernel's, and like Go's it is not one to rely on. Entries added during the loop may or may
  not be seen.
- A `range` over a map cannot be written inside another one. A function called from the body can have its
  own.
- **A slice of an array on the stack cannot be made in the body**, nor assigned there: `b := buf[:]` goes
  before the loop, and `b[i]` in it is fine. The body runs on the stack of its function through a pointer,
  and the verifier does not let a pointer to the stack be stored that way. Slices of the packet, of map
  values and of package-level arrays are not affected.
- A function with such a loop keeps fewer values in registers and does not reuse stack space, so it needs
  more stack than it otherwise would.
- Needs Linux 5.13.

### Map kinds

A directive in the comment above the map selects another kind:

| Directive                        | Kind                 | Notes                                                              |
| -------------------------------- | -------------------- | ------------------------------------------------------------------ |
| none                             | hash                 |                                                                    |
| `//bpf:lru`                      | LRU hash             | the least recently used entry is evicted when full                 |
| `//bpf:percpu`                   | per-CPU hash         | every CPU has its own value per key                                |
| `//bpf:lru` and `//bpf:percpu`   | per-CPU LRU hash     |                                                                    |
| `//bpf:array`                    | array                | keys are `uint32` indexes `0..n-1`, all present from the start     |
| `//bpf:array` and `//bpf:percpu` | per-CPU array        |                                                                    |
| `//bpf:lpm`                      | longest prefix match | see below                                                          |
| `//bpf:bloom`                    | bloom filter         | a set, `map[K]struct{}`; see below                                 |
| none, on a `map[K]*bpf.Sock`     | sockets              | section 2, "Maps of sockets"; `//bpf:array` indexes them by number |
| none, on a `map[K]map[K2]V`      | map of maps          | see "Maps of maps"; `//bpf:array` makes the outer one an array     |

**Per-CPU maps** make counters exact without atomics: a program only touches the value of the CPU it runs on.
Userland gets an `*rt.PerCPUMap[K, V]` whose `Get` and `All` return a slice with one value per CPU; `rt.Sum`
adds up counters.

**Array maps** cannot have entries deleted, and a lookup of an index in range always succeeds.

**LPM maps** match the longest stored prefix. The key is a struct that starts with a `uint32` prefix length in
bits:

```go
type Prefix struct {
	Bits uint32
	Addr [4]byte
}

//bpf:lpm
var routes = make(map[Prefix]uint32, 1024)

hop, ok := routes[Prefix{Bits: 32, Addr: addr}] // finds e.g. 10.1.0.0/16
```

Userland stores prefixes with `objs.Routes.Put(Prefix{Bits: 16, …}, hop)`.

**Bloom filters** are sets that can only grow and that answer "definitely not in it" or "probably in it".
They are written as Go's set, and take little memory for what they hold:

```go
//bpf:bloom
var seen = make(map[Flow]struct{}, 100_000)

seen[f] = struct{}{}             // add
if _, ok := seen[f]; !ok { … }   // certainly new
```

`delete` and `range` do not work on one. Userland gets an `*rt.Bloom[Flow]` with `Add` and `Has`. Run as
plain Go the set is exact, so a test never sees the false "probably in it" that the kernel can give.

### Maps of maps

A map whose values are maps is a map of maps: one map per tenant, per interface, per configuration version.

```go
var perTenant = make(map[uint32]map[Flow]uint64, 64)

flows := perTenant[id]
if flows == nil {
	return bpf.XDPPass       // no map for this tenant
}
flows[f]++
```

- The kernel side looks an inner map up and then uses it like any other: read, assign, `delete`, and
  `map[K2]*V` for values changed in place. It cannot be ranged over.
- The inner maps are **made and put in from userland**: `objs.PerTenant.New(id, size)` makes one and returns
  its `*rt.Map[Flow, uint64]`; `Put`, `Get` and `Delete` do the rest. Swapping a whole map with one `Put` is
  how a new configuration goes in at once.
- A missing inner map is `nil`, and behaves like a nil map in Go: reading finds nothing, `delete` does
  nothing, and assigning to an entry panics.
- The inner maps are hash maps. `//bpf:array` on the declaration makes the outer map an array indexed by
  `uint32`.

### Maps keyed by a kernel object

A map whose key is a pointer to a `//bpf:kernel` struct keeps its values with the kernel objects themselves:
the kernel stores a value with each task (or socket, cgroup, inode) that was given one, and frees it when the
object goes. There is no size to pick, no entry to clean up when a process exits, and no pid that can be
reused under you.

```go
//bpf:kernel task_struct
type task struct {
	Leader *task `bpf:"group_leader"`
}

var (
	entered = map[*task]uint64{}       // when each thread entered the kernel
	usage   = map[*task]*Usage{}       // per process
)

//bpf:tp_btf sys_exit
func exit(ctx *bpf.Tracing) int {
	t := bpf.CurrentTask[task]()
	start := entered[t]
	…
	u := usage[t.Leader]
	if u == nil {
		usage[t.Leader] = &Usage{}     // gives the task a value
		if u = usage[t.Leader]; u == nil {
			return 0                   // the kernel had no memory for it
		}
	}
	atomic.AddUint64(&u.Calls, 1)
}
```

| Key points to | The value is kept with | Userland names the object by | Linux |
| ------------- | ---------------------- | ---------------------------- | ----- |
| `task_struct` | a task: a thread       | a pidfd                      | 5.11  |
| `sock`        | a socket               | the socket                   | 5.2   |
| `cgroup`      | a cgroup               | its directory, opened        | 6.2   |
| `inode`       | an inode               | an open file                 | 5.10  |

- Lookups, `m[k] = v`, `m[k]++`, `v, ok := m[k]` and `delete` work as for other maps. The map takes no
  directive, and a size given with `make` is ignored.
- The key must be a pointer the verifier knows the type of: `bpf.CurrentTask` or `bpf.Arg` in a fentry, fexit,
  tp_btf or lsm program, a pointer field of one of those (`t.Leader`), or the result of a kernel function. A
  pointer made with `bpf.KernelPointer` is a compile error.
- To the kernel every thread is a task. For data per process, key by the thread that started it:
  `group_leader`.
- Which programs may use which kind is up to the kernel; the verifier says `unknown func` or
  `program of this type cannot use helper` otherwise. Tasks and cgroups work in tracing programs. Sockets
  work in fentry and fexit programs on functions that take a `struct sock *`. Inodes are for LSM programs.

Userland gets an `*rt.Storage[V]`. It has no pointers into the kernel, so it names an object by a file
descriptor that refers to it:

```go
u, ok := objs.Usage.Process(pid)       // opens a pidfd for pid and closes it again
n, ok := objs.PerGroup.File(dir)       // dir is the opened cgroup directory, an *os.File
err := objs.Usage.Put(fd, Usage{})     // Get, Put and Delete take the descriptor itself
```

The kernel has no list of the objects that have a value, so there is no `All`: `examples/systime` walks
`/proc` and asks for each process.

### Channels

```go
var events = make(chan Event, 1024)
```

A package-level channel becomes a ring buffer with room for that many elements. Kernel code can only send
on it (a channel that both sides send on and receive from is a queue, below):

```go
events <- ev            // dropped if the buffer is full

select {                // the same, noticing the drop
case events <- ev:
default:
	lost++
}
```

Userland gets `objs.Events`, a real `<-chan Event`. It is closed by `objs.Close()`.

### Queues and stacks

A channel marked `//bpf:queue` is not a ring buffer to userland but a queue that **both sides** put values in
and take values out of: work handed from userland to the kernel, or from one program to a later one.

```go
//bpf:queue
var jobs = make(chan Job, 256)

jobs <- j                // dropped if the queue is full; select notices, as above

select {                 // take one out, if there is one
case j := <-jobs:
	…
default:
}
```

Receiving is always written as a `select` with a `default`: a plain `j := <-jobs` would wait for a value in
Go, and a BPF program cannot wait. Userland gets an `*rt.Queue[Job]` with `Push`, `Pop` and `Peek`.

`//bpf:stack` is the same with the newest value coming out first. Go has no such channel: run as plain Go a
stack hands values back oldest first, like any channel.

### Arrays of programs (tail calls)

A package-level array of functions with the signature of a program holds programs, and calling a slot hands
over to the program in it: that program runs with the same context, and what it returns is the result of the
whole run. This is BPF's tail call. It is how a long program is cut into stages that are each verified on
their own, and how userland replaces a part of a running program.

```go
var stages = [4]func(*bpf.XDP) uint32{1: parseV4, 2: parseV6}

//bpf:xdp
func entry(ctx *bpf.XDP) uint32 {
	…
	if next := stages[proto]; next != nil {
		return next(ctx)
	}
	return bpf.XDPPass       // nothing in that slot
}

//bpf:xdp
func parseV4(ctx *bpf.XDP) uint32 { … }
```

- The call is written `return stages[i](ctx)`, in the function of the program itself, with the program's
  context. The call does not come back, so it cannot be anywhere Go would expect it to.
- A slot can be empty. Calling it without the test, `return stages[i](ctx)`, is calling nil: a panic, which
  ends the program with 0. With the test, the program goes on behind the `if`. The test and the call belong
  together as shown: BPF cannot look into a slot, it can only try the call.
- The declaration can fill slots with programs of the package, and the generated `Load` puts them in.
  Userland changes them with `objs.Stages.Set(slot, objs.ParseV6)` and `Clear(slot)`, also while the
  programs run.
- A program cannot be listed in an array that it calls itself: Go rejects that as an initialization cycle.
  Put it in from userland.
- The programs of one array are of one kind. A program that uses `defer` cannot hand over, and the kernel
  stops a chain after 33 hand-overs.
- Package-level variables and maps are shared between the stages, which is how they pass each other what
  they found; the stack is not.

### Redirecting packets

An XDP program sends a packet somewhere else through one of three maps of package `bpf`:

```go
var ports = bpf.NewDevMap(64)    // out of another network interface
var cpus  = bpf.NewCPUMap(16)    // to another CPU, which runs the network stack on it
var socks = bpf.NewXSKMap(16)    // to an AF_XDP socket in userland

return ports.Redirect(slot, bpf.XDPPass)
```

`Redirect` returns `bpf.XDPRedirect` when the slot is in use, which the program returns in turn, and
otherwise its second argument. Userland fills the slots through an `*rt.Map[uint32, uint32]`: an interface
index for a `DevMap`, a queue length for the CPU that a `CPUMap` slot stands for, and the file descriptor of
a socket for the receive queue that an `XSKMap` slot stands for.

### Package-level variables

```go
var (
	total   uint64
	enabled bool   = true
	limits  = [4]uint32{10, 100, 1000, 10000}
	conf    struct{ MinUID, MaxUID uint32 }
)
```

Variables of integer, bool, array and struct type live in memory that the kernel programs and userland share.
Kernel code reads and writes them directly. Initial values must be built from constants: constant expressions
and array or struct literals of them.

Userland gets an `*rt.Var[T]` per variable, with `Load()` and `Store(v)`. Because the memory is shared, a
`Store` is visible to the kernel at once. This is the way to pass configuration in and read counters out.

A variable of an atomic type (`atomic.Uint64`) is seen from userland as the integer it holds.

The kernel is told the names and types of the variables, as it is for the keys and values of maps, so
`bpftool map dump` shows them by name.

### Stack traces

```go
var stacks = bpf.NewStackMap(4096)

id := bpf.StackID(ctx, &stacks, 0)              // kernel stack
id  = bpf.StackID(ctx, &stacks, bpf.UserStack)  // user stack
```

`StackID` records the current stack and returns its id, or a negative error. Equal stacks get the same id, so
the id can be a map key. Userland reads the return addresses with `objs.Stacks.Lookup(id)`. Addresses are not
symbolised.

### Timers

`time.AfterFunc(d, f)` is a timer of the kernel: `f` runs once, `d` from now, whatever the program that set
it is doing by then. It is how a BPF program does something later, or regularly:

```go
var seen = make(map[uint32]uint64, 4096) // when a source was last seen

// sweep takes out the sources that have been quiet for a minute, and
// comes back in ten seconds.
func sweep() {
	now := bpf.KtimeGetNs()
	for src, last := range seen {
		if now-last > uint64(time.Minute) {
			delete(seen, src)
		}
	}
	time.AfterFunc(10*time.Second, sweep)
}

//bpf:xdp
func Count(ctx *bpf.XDP) int {
	...
	if first {
		time.AfterFunc(10*time.Second, sweep)
	}
	return bpf.XDPPass
}
```

- **The function is one of the package, or a function literal that uses no variables of the function around
  it.** It takes nothing and returns nothing, and it has no context: there is no packet any more. Maps,
  package-level variables and the helpers of the program's type are there.
- **There is one timer for each function.** Calling `time.AfterFunc` for a function whose timer is still to
  go off sets that timer again; in Go there would be two. A function that calls `time.AfterFunc` with itself
  runs regularly.
- `t := time.AfterFunc(d, f)` gives the timer, and `t.Stop()` and `t.Reset(d)` work on it in the function
  that got it, with the results Go gives. A timer cannot be passed on or kept, and a function cannot stop
  the timer that called it.
- A timer function runs in the kernel on its own, some time after `d`, on any CPU, possibly while a program
  runs on another: what it shares with programs needs `sync/atomic` or a `sync.Mutex`, as between programs.
- Timers do not work in the tracing kinds of program: kprobe, tracepoint, raw_tracepoint and perf_event.
  They need Linux 5.15.
- The timers go when the program is unloaded. As plain Go, `time.AfterFunc` is Go's own.

## 4. Packets

`ctx.Packet()` returns the packet as a `bpf.Packet`, which is a `[]byte`. Every access is bounds-checked against the end of the packet,
which is the check the verifier insists on; you do not write it yourself.

```go
pkt := ctx.Packet()
proto := pkt[23]                              // one byte
port := binary.BigEndian.Uint16(pkt[36:38])   // two bytes, big-endian
tail := pkt[14:]                              // a sub-slice, with its own length
n := len(pkt)
pkt[22]--                                     // XDP and TC may write
binary.BigEndian.PutUint16(pkt[36:], 8080)    // write two bytes, big-endian
```

An access past the end of the packet is a run-time panic: the program ends and returns 0 (see section 7).

### Headers as structs

```go
type ethhdr struct {
	dst, src [6]byte
	proto    uint16 // big-endian
}

eth := (*ethhdr)(unsafe.Pointer(&pkt[0]))
if bits.ReverseBytes16(eth.proto) != 0x0800 {
	return bpf.XDPPass
}
ip := (*iphdr)(unsafe.Pointer(&pkt[14]))
ihl := int(ip.verIHL&0x0f) * 4
tcp := (*tcphdr)(unsafe.Pointer(&pkt[14+ihl]))
```

The cast compiles to nothing; each field access is a bounds-checked packet access. Fields hold the bytes as
they are on the wire, so multi-byte fields are big-endian: convert with `bits.ReverseBytes16`, `32` or `64`,
the equivalents of `ntohs` and `ntohl`.

### The headers

The packet that `ctx.Packet()` gives is a `bpf.Packet`: a `[]byte` with methods that find the headers of an
Ethernet frame in it, so most programs need no offsets and no casts.

| Method                              | What it gives                                                                                        |
| ----------------------------------- | ---------------------------------------------------------------------------------------------------- |
| `p.EtherType() uint16`              | what the frame carries, `syscall.ETH_P_IP` for IPv4; 0 if `p` is shorter than an Ethernet header     |
| `p.IPv4() (bpf.IPv4, bool)`         | a copy of the IPv4 header, and whether there is one                                                  |
| `p.IPv6() (bpf.IPv6, bool)`         | the same for IPv6                                                                                    |
| `p.Src()`, `p.Dst()` `netip.Addr`   | where the packet comes from and goes to, IPv4 or IPv6; the `Addr` that is none if it is not IP       |
| `p.UDP(more) (off int, v6 bool)`    | where the UDP header is, if at least `more` bytes follow it; 0 if it is not UDP                      |
| `p.ReplyUDP(off, v6)`               | turns the datagram round in place: addresses, ports, lengths and checksums, for the packet as it is  |
| `p.Sum() uint32`, `bpf.Fold(sum)`   | the checksum of IP, UDP and TCP: the sum of `p`, eight bytes at a time, and the checksum of a sum    |
| `bpf.Move(dst, src)`                | `copy` eight bytes at a time, for runs of bytes too long for the verifier one by one                 |

```go
p := ctx.Packet()
if ip, ok := p.IPv4(); ok && ip.Proto == syscall.IPPROTO_TCP {
	seen[netip.AddrFrom4(ip.Src)]++
}
udp, v6 := p.UDP(12)
if udp == 0 {
	return bpf.XDPPass
}
// … change what follows the UDP header …
p.ReplyUDP(udp, v6)
return bpf.XDPTx
```

The numbers of the protocols are the constants of package `syscall`, as in any Go program; `bpf.Htons` is
for comparing them with a field of a header, which is in network byte order. A `bpf.Packet` is passed to a
function that takes a `[]byte` as it is, a cut of one is a `bpf.Packet` again, `p[14:].Sum()`, and other
bytes become one by conversion: `bpf.Packet(buf[:]).Sum()`. To change a header in place, lay the struct
over the packet as above: `(*bpf.IPv4)(unsafe.Pointer(&p[bpf.EthernetLen]))`.

The methods are Go like a program's own, in `packet.go` of package `bpf`, with nothing the compiler knows
about: read it for how such things are written. `examples/xdpdns` is built on them.

### Loops over the packet

The verifier must be able to bound every offset into the packet. Give loops over the packet a limit:

```go
for i, b := range pkt[14:54] { … }
for i, b := range pkt[14:14+n] { … }           // n from the packet, at most 65535
for i := 0; i < len(pkt) && i < 64; i++ { … }
```

A plain `range pkt` is rejected by the verifier: the whole packet has no length it knows.

### Limits

- A loop over the packet needs a bound the verifier can see: `range pkt[:64]`, not `range pkt`.
- An index or offset into the packet that is only known at run time must have a bound too: derived from a
  byte or masked, for example.
- The verifier follows a pointer into the packet for 64k, counting what it could have moved by, not what it
  has. So a slice of the packet can start at a place only known at run time up to 16383, and be indexed with
  a number only known at run time up to 32767. Beyond that is a panic. A slice that starts at a place known
  when compiling, `ctx.Packet()[14:]`, can be indexed all the way.

### Slices of arrays

Any array can be sliced: one in a local variable, in a package-level variable, or in a map value reached
through a pointer. Such slices work as in Go, and can be passed to and returned from functions:

```go
var buf [64]byte
n := copy(buf[:], pkt[14:78])          // copy returns the number of elements copied
key := buf[:16]
rest := buf[16:n]
for len(rest) >= 4 {                   // walk a slice by cutting off its front
	sum += binary.BigEndian.Uint32(rest)
	rest = rest[4:]
}

func sum(s []byte) (h uint64) {        // works for slices of arrays and of the packet
	for _, b := range s {
		h = h*31 + uint64(b)
	}
	return h
}
```

- The elements can be integers, or arrays or structs of them.
- `len`, `cap`, indexing, `range`, slicing, `copy`, `clear`, comparison with `nil` and `encoding/binary` work
  on them.
- From package `slices`: `Index`, `Contains`, `Equal`, `Reverse`, `Min`, `Max`, `Sort` and `BinarySearch`, on
  slices of integers, the packet included. `Min` and `Max` of an empty slice panic, as in Go.
- **`slices.Sort` is for small arrays.** It compares neighbours as often as the square of the length, and the
  verifier follows every step: 64 numbers take a fifth of what it is willing to follow for a program, 100
  take half. `slices.BinarySearch` gives what Go gives for a sorted slice, and looks at every element to
  find it.
- `make([]T, n)` with a constant `n` gives a slice of an array on the stack.
- There is no `append`, and a slice cannot be stored in a struct, an array, a map or a package-level variable.
- A slice cannot be extended beyond its length: `cap(s) == len(s)`. In Go, `s[:n]` may reach past `len(s)` up
  to the capacity; here that panics.
- A function cannot return a slice of an array on its own stack, and a slice cannot be the packet on one
  path and an array on another. Both are compile errors.
- A function that takes a slice is compiled once for each kind of slice it is given (packet or array).

Slices cost stack: each is three words, 24 bytes, of the 512 a function has.

### Strings

A string is a slice of bytes that cannot be written to, and it is compiled as one. String constants work, and
so do strings made from bytes with `string(b)`, where `b` is a slice of the packet or of an array:

```go
var comm [16]byte
bpf.GetCurrentComm(&comm)
name := bpf.CString(comm[:])           // the bytes before the first 0
if name == "sshd" || strings.HasPrefix(name, "systemd-") {
	…
}

switch method := string(pkt[:n]); method {
case "GET", "HEAD":
	…
}

func ext(path string) string {         // strings are passed and returned like slices
	if i := strings.IndexByte(path, '.'); i >= 0 {
		return path[i:]
	}
	return ""
}
```

- `==` and `!=`, `switch`, `len`, indexing (`s[i]` is a byte), slicing, `copy(dst, s)`, and named string types
  work.
- From the standard library, in `strings` and for slices of bytes in `bytes`: `HasPrefix`, `HasSuffix`,
  `Index`, `IndexByte`, `LastIndex`, `LastIndexByte`, `IndexAny`, `Contains`, `ContainsAny`, `Count`, `Compare`,
  `EqualFold`, `Cut`, `TrimPrefix`, `TrimSuffix`, `TrimSpace`, `Trim`, `TrimLeft` and `TrimRight`, and
  `bytes.Equal`. None of them makes a new string: what `Cut` and the `Trim` functions give back are parts of
  their argument, as slicing it would.
- **A set of characters is a constant of ASCII.** `IndexAny`, `ContainsAny`, `Trim`, `TrimLeft` and
  `TrimRight` take the set as a string, as in `strings.Trim(s, " \t")`. Its bytes are compiled into the
  program, so it cannot be a variable, and Go takes it apart into characters where BPF code sees bytes.
- **`Count` with an empty string counts bytes.** Go gives one more than the number of characters; here it is
  one more than the number of bytes, which is the same for ASCII.
- **`EqualFold` and `TrimSpace` know ASCII only.** Case is the case of the letters a to z, and white space is
  space, tab, newline, vertical tab, form feed and carriage return. Go knows the letters and the spaces of
  Unicode.
- **Text is made in an array.** Nothing makes a new string, but `bpf.Sprintf` writes one into an array of
  bytes, with the format and verbs of `bpf.Printf` and up to twelve values:

  ```go
  var line [32]byte
  n := bpf.Sprintf(&line, "%s:%d", &comm, pid) // n bytes of text, and a zero byte behind them
  events <- Event{Text: line}
  ```

  Text that does not fit is cut off. It needs Linux 5.13.

- `bpf.CString(b)` is `b` up to its first zero byte: the kernel keeps names in fixed-size arrays padded with
  zeros.
- **`string(b)` does not copy.** The string is `b`'s memory under another type; if `b` changes later, so does
  the string. Go copies.
- A string cannot be made longer: there is no `+`, and no `[]byte(s)`. To change text, `copy` it into an array.
- `<` and the other ordered comparisons, and `range` over a string (which decodes UTF-8), are not supported.
  `strings.Compare` gives the order of two strings.
- Like a slice, a string cannot be stored in a struct, an array, a map or a package-level variable, and a
  map cannot have string keys. Store a fixed-size byte array, and make a string of it where you need one.
- Like a slice, a string cannot be a constant on one path and the packet on another, and a function cannot
  return its parameter in one place and a constant in another.

Comparing with a constant costs two instructions per byte and no loop. Comparing two strings that are both
only known at run time is a loop, which the verifier follows for every length, so keep such strings short:
cut them from arrays, or from the packet with a constant bound (`pkt[40:56]`).

The same goes for searching. Looking for a constant (`strings.Index(s, "://")`, `strings.Cut(s, "=")`) is one
loop over `s`. Looking for a string that is only known at run time is a loop in a loop, the costliest thing
here for the verifier: on Linux 6.18, 16 bytes in 16 bytes takes about 40,000 of the million instructions it
is willing to follow for a program, and 32 bytes in 64 about 150,000. `LastIndexByte` and `TrimSpace` read
all of the string, from the start, where Go starts at the end: a loop that counts down from a length it does
not know never ends for the verifier.

What a search finds is a number like any other, to index and slice with:

```go
if i := strings.Index(line, ": "); i >= 0 {
	name, value := line[:i], strings.TrimSpace(line[i+2:])
	…
}
```

## 5. Kernel structs

To read a kernel data structure, declare a Go struct with the fields you need and mark it with the kernel
struct's name:

```go
//bpf:kernel task_struct
type task struct {
	Pid        int32            // matched to "pid"
	ProcessID  int32 `bpf:"tgid"`
	Comm       [16]byte
	RealParent *task            // matched to "real_parent"
}

t := bpf.CurrentTask[task]()
parent := t.RealParent.ProcessID
```

- A field is matched to the kernel's by name: the `bpf:"…"` tag, or the Go name in snake_case. Fields inside
  anonymous structs and unions are found.
- You list only the fields you use. The layout of your struct does not matter: the offset of every field is
  looked up in the running kernel's type information when the program is loaded. One compiled program follows
  the layout of whatever kernel it runs on.
- `Load` fails with a clear error if the kernel has no such field or the field has a different size. Bitfields
  are not supported.
- Kernel memory is read-only.

Pointers come from `bpf.CurrentTask[T]()`, from `bpf.Arg` (below), from pointer fields of other kernel
structs, or from an address in a register or tracepoint argument through `bpf.KernelPointer[T](addr)`.

By default a field read calls `bpf_probe_read_kernel`. A nil or bad pointer reads as zero.

Reading kernel structs needs a kernel built with `CONFIG_DEBUG_INFO_BTF` (`/sys/kernel/btf/vmlinux` exists),
which distribution kernels have.

### Writing the declarations

`go2bpf -kernel` writes these structs from the kernel's own type information, so the names and types do not
have to be looked up and typed in:

```
$ go2bpf -kernel -o kernel.go task_struct:pid,tgid,comm,real_parent,mm mm_struct:start_stack
```

```go
//bpf:kernel task_struct
type TaskStruct struct {
	Pid        int32
	Tgid       int32
	Comm       [16]byte
	RealParent *TaskStruct
	Mm         *MmStruct
}

//bpf:kernel mm_struct
type MmStruct struct {
	StartStack uint64
}
```

- Each argument is a kernel struct or union, optionally with the fields wanted after a colon. Without a list
  it gets every field that has a Go equivalent, which for `task_struct` is some 160 of them. That is a
  convenient way to see what there is; fields that are not used cost nothing and can be deleted.
- A pointer to another struct on the command line becomes a pointer to its Go type, and a struct held by value
  becomes that type. Other pointers become `uint64`, with the C type in a comment.
- Bitfields, structs that were not asked for, and types Go has no equivalent of are left out; asking for such
  a field by name is an error that says why.
- A field whose name does not survive the trip to Go and back (`__state`) gets a `bpf:"…"` tag.
- The file is for the `bpf` build tag and for package `main`; `-pkg` names another package.
- The declarations are written from the kernel the command runs on, or from a file of type information given
  with `-btf`. Since only names and types are taken, not offsets, they are good for other kernels that have
  the same fields.

### Direct loads

In `fentry`, `fexit` and `tp_btf` programs the kernel knows the type of every argument. Take pointer arguments
with `bpf.Arg`:

```go
//bpf:kernel open_how
type openHow struct{ Flags, Mode uint64 }

// long do_sys_openat2(int dfd, const char __user *filename, struct open_how *how)
//
//bpf:fentry do_sys_openat2
func open(ctx *bpf.Tracing) int {
	dfd := int32(ctx.Args[0])
	how := bpf.Arg[openHow](ctx, 2)
	flags := how.Flags
	…
}
```

Reading a field through `bpf.Arg`, through `bpf.CurrentTask`, or through a pointer loaded from such a struct
is then a single load instruction, with no helper call. The compiler falls back to the helper for arrays,
run-time indexes, pointers that were passed to another function, and `bpf.KernelPointer`.

### Kernel functions (kfuncs)

Besides the helpers in package `bpf`, the kernel offers functions of its own to BPF programs, and everything it
has added in recent years comes this way. Declare the ones you use with `//bpf:kfunc`, and call them:

```go
//bpf:kernel task_struct
type task struct{ Pid, Tgid int32 }

//bpf:kfunc bpf_task_from_pid
func taskFromPid(pid int32) *task { return nil }

//bpf:kfunc bpf_task_release
func taskRelease(t *task) {}

t := taskFromPid(pid)
if t == nil {
	return 0
}
tgid := t.Tgid // a direct load
taskRelease(t)
```

- The directive names the kernel function; without a name it is the Go function's own name.
- The body is not used in BPF. It is there so that the package is ordinary Go, and it is what runs when the
  code is run as plain Go. A declaration without a body works too.
- Arguments and the result are integers and pointers, five arguments at most. The verifier checks each call
  against the kernel's declaration of the function, so a wrong signature is an error when the program is
  loaded, not when it is compiled.
- A pointer to a `//bpf:kernel` struct returned by a kernel function is one the verifier knows the type of:
  its fields are read with direct loads, in any kind of program. It can be nil, and the verifier insists on
  the check.
- Which functions exist, and which kinds of program may call them, depends on the kernel version. A missing
  function is an error when the program is loaded. Functions of kernel modules cannot be called.

**References.** Many kernel functions hand out something that must be given back (`bpf_task_from_pid` and
`bpf_task_release`, iterators and their `destroy`). The verifier rejects a program that can end without doing
so, and that includes ending in a panic. Release with `defer`, right after checking that there is something
to release: deferred calls run on a panic too. Between taking the reference and the `defer` statement, do
nothing that can panic.

**The number iterator by hand.** A `range` loop is compiled to the kernel's number iterator (see "Loops" in
section 6). In the program types where that is not done, or for a range that does not start at 0, it can be
called like any other kernel function:

```go
type iterNum struct{ opaque uint64 } // struct bpf_iter_num

//bpf:kfunc
func bpf_iter_num_new(it *iterNum, start, end int32) int32 { return 0 }

//bpf:kfunc
func bpf_iter_num_next(it *iterNum) *int32 { return nil }

//bpf:kfunc
func bpf_iter_num_destroy(it *iterNum) {}

var it iterNum
bpf_iter_num_new(&it, 0, n)
for {
	p := bpf_iter_num_next(&it)
	if p == nil {
		break
	}
	sum += uint32(*p)
}
bpf_iter_num_destroy(&it)
```

An iterator is such a reference: either `defer bpf_iter_num_destroy(&it)` right after creating it, or do
nothing in the loop that can panic.

## 6. The Go subset

### Works

- Integers of all sizes, bools, with Go's semantics: wraparound at the type's width, signed and unsigned
  comparison, shifts by more than the width, division.
- Structs, arrays, nested as you like; pointers to them; `new`.
- `if`, `for` (all forms), `switch`, `fallthrough`, `goto`, labeled `break` and `continue`, `&&` and `||`.
  A `range` loop and a loop with three clauses are compiled differently; see "Loops" below.
- `range` over an integer, an array, a pointer to an array, a package-level table, a slice, part of the
  packet, and a map (section 3).
- Slices of arrays and of the packet, with `len`, `cap`, `copy` and `make` with a constant length; see
  section 4.
- Strings: constants and strings made of bytes, compared with `==` and `!=`, indexed and sliced; see section 4.
- Functions and methods (pointer and value receivers), generics, any number of arguments and results, structs
  and arrays passed and returned by value. `//bpf:global` has the kernel verify a function on its own; see
  "Global functions" below.
- Function literals, also ones that use the variables around them; see "Function literals" below.
- Functions as arguments: a function, a method or a literal that is passed to another function; see
  "Functions as arguments" below.
- `==` and `!=` on structs and arrays.
- `min`, `max`, `len` of arrays, constants and `iota`.
- `println` and `bpf.Printf` for debugging.
- A fixed set of functions of the standard library; "The standard library" in section 9 lists them.

### Does not work, and what to do instead

| Go                                                                              | Instead                                                                                                         |
| ------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| strings in structs, maps and variables; `+` on strings; `[]byte(s)`             | a fixed-size byte array, and strings of it                                                                      |
| `append`, `make([]T, n)` with a variable `n`, slices stored in structs or maps  | a fixed-size array, and slices of it                                                                            |
| local maps and channels                                                         | package-level ones                                                                                              |
| `len(m)`                                                                        | count in a `range` over the map, or in userland                                                                 |
| a function that is stored in a struct or a map, returned, or chosen at run time | pass it as an argument; see "Functions as arguments". An array of programs is the exception: section 3          |
| `defer` in a loop                                                               | see "defer" below                                                                                               |
| goroutines, a receive that waits, `select` with more than one case              | none: a program runs to completion. A `//bpf:queue` channel can be received from in a `select` with a `default` |
| a struct in an interface, an interface in a map, error types of your own        | a pointer in the interface; see "Interfaces" and "Errors" below                                                 |
| floating point                                                                  | integers                                                                                                        |
| recursion                                                                       | a bounded loop                                                                                                  |
| `time`, `fmt`, `errors`, the rest of the standard library                       | the helpers in package `bpf`                                                                                    |

Each of these is reported at compile time with its source position.

### Loops

The verifier does not prove that a loop ends: it runs it, round by round, keeping track of every value, and
stops after a million instructions. A loop of a few thousand rounds is too long for it, and so is a short one
with an `if` in it, since it then follows every combination.

The kernel has a second kind of loop, which the verifier checks by going round until what it knows stops
changing. That takes a few rounds whatever the bound is. **A `range` loop is compiled to that kind:**

```go
for i := range n { … }             // n rounds, n only known at run time: checked once
for i, b := range pkt[14:14+n] { … }
for i := 0; i < n; i++ { … }       // an ordinary loop: checked round by round
```

So the way you write a loop says how it is checked.

- **`range`** when the number of rounds is large, or not known. The verifier knows the counter is below the
  bound, and nothing else about it.
- **Three clauses** when the rounds are few and the verifier has to know the counter exactly, or when the loop
  is hot: the `range` form costs a call into the kernel per round, a few nanoseconds.

The details:

- A `range` with a constant bound of 32 or less is left an ordinary loop: `for i := range 4`, or a `range`
  over a small array.
- A `range` loop makes at most 8388608 rounds, the kernel's limit. More is a compile error for a constant
  bound, and a panic at run time otherwise.
- In the loop the verifier forgets what it knew about variables that change from round to round: they are
  "some number" afterwards. Indexing with one is fine, as the compiler checks every index. Should the
  verifier reject a loop as `range` that it accepts with three clauses, this is why.
- `break`, `continue`, labels, `return` and panics in the loop all work.
- Each `range` loop costs 16 bytes of stack.
- It needs Linux 6.4, and is used in XDP, tc, cgroup_skb, fentry, fexit, tp_btf and lsm programs. In the
  other program types (kprobe, tracepoint, raw_tracepoint, uprobe, perf_event, cgroup_sock_addr) older
  kernels do not allow the call, and a `range` loop is an ordinary loop there.

### Function literals

A function literal can use the variables of the function it is written in, and change them:

```go
sum, n := uint64(0), 0
add := func(x uint64) {
	sum += x
	n++
}
add(3)
add(uint64(pkt[0]))

defer func() {
	if verdict == bpf.XDPDrop {    // verdict is the named result of the function
		dropped += n
	}
}()
```

- The literal has to be **called or deferred in the function that makes it, or passed to a function** from
  there (see below). It cannot be stored in a struct or a map, or returned: BPF cannot call a function it
  only learns of at run time, and has no heap for the variables to live on once their function has returned.
- The variables are shared, as in Go: the literal sees later changes, and the function sees the literal's.
- A literal in a literal works, and can use variables of both functions around it.
- Slices and strings, the packet among them, can be used in a literal but not assigned to there:
  `pkt[i]` yes, `pkt = pkt[1:]` no.

### Functions as arguments

A function can be passed to another function, which calls it or passes it on:

```go
func each(p []byte, f func(i int, b byte)) {
	for i, b := range p {
		f(i, b)
	}
}

func find(p []byte, ok func(byte) bool) int { … }

odd := 0
each(pkt[:20], func(i int, b byte) {       // a literal, with a variable of this function
	if b&1 != 0 {
		odd++
	}
})
at := find(pkt, isSpace)                    // a function by its name
n := count(words[:], bits.OnesCount32)      // one of the standard library that works
sum := apply(nums[:], total.add)            // a method of a value
```

BPF has no call of a function that is only known when the program runs, so this works where the compiler can
tell which function it is: `each` is compiled once for every function it is given, and in each of those the
call of `f` is an ordinary call. That decides what can be passed:

- a function or method by its name, a method of a value (`total.add`) or of a type (`(*acc).add`), a function
  literal, or `nil`;
- a parameter that is a function, passed on to the next function, also from inside a literal;
- a variable that is set once: `f := double`.

What cannot: a function out of a struct, an array or a map, the result of a call, or a variable that is one
function in one place and another elsewhere. Functions cannot be returned.

- `f == nil` and `f != nil` work, and are decided when compiling. Calling `nil` is a panic.
- Named function types (`type visitor func(byte) bool`) and generic functions (`func reduce[T any](xs []T,
acc T, f func(T, T) T) T`) work.
- `defer f()` works on a parameter.
- A function that is given functions is treated as one that may panic, since what it is given may.
- Every function a function is given is another copy of it in the program. A helper that many callers give
  a literal to grows the program by its size each time.
- Of the standard library only what "The standard library" lists exists; the functions there that take a
  function themselves, `slices.IndexFunc` and the like, are not among them yet.

### Global functions

The verifier checks an ordinary function again for every place it is called from, with everything it knows
about the arguments at that place. That is what lets a function take the packet, and it is also why a large
program can run into the verifier's limit of a million instructions: a parser called from five places is
verified five times, or more.

A function marked `//bpf:global` is verified **once**, on its own. The kernel then only knows the types of
its parameters, and at a call only checks the arguments against those types:

```go
type State struct {
	Flows uint64
	Last  [16]byte
}

//bpf:global
func account(ctx *bpf.XDP, st *State, proto uint32) uint32 {
	pkt := ctx.Packet()
	…
}

n := account(ctx, &st, 17)
```

It is called like any other function. What can cross the call is limited to what the kernel can describe:

- **Parameters** are integers, the program's context (`ctx`), and pointers to integers, arrays, and structs
  of those; a struct or array can also be passed by value. No slices or strings (pass a pointer to an
  array, or the context and take the packet again), no pointers to `//bpf:kernel` structs, and no struct
  with a pointer in it.
- **Results** are integers, arrays and structs of those; several results are fine.
- At most five parameters, and four if the function has more than one result, a result that is not an
  integer, or can panic. Put them in a struct otherwise.
- **The verifier forgets across the call.** What a pointer parameter points to and what the function returns
  are, to the caller, any number at all. An index that comes back from a global function needs its bounds
  check (the compiler adds Go's, as always), and a length that was checked before the call is not known to
  the callee: it checks again.
- A nil pointer for a parameter is a panic at the start of the function.
- A global function is still compiled once for every program that uses it, so it can take the context of
  only one kind of program.

Use it for the big, self-contained parts of a program that are called from several places. Small helpers are
better left alone: the verifier learns more from an ordinary function. Needs Linux 5.12; a context
parameter in tracepoint, `tp_btf`, `fentry`, `fexit` and `lsm` programs needs Linux 6.8.

### Libraries

Kernel code can be in more than one package. A program can call the functions of the packages it imports
that are in its own module: they are compiled
into the program like its own functions, and only the ones that are called.

```go
package headers // in the module of the program

func Port(p []byte, at int) uint16 { return binary.BigEndian.Uint16(p[at+2:]) }
```

```go
import "example.org/snoop/headers"

//bpf:xdp
func count(ctx *bpf.XDP) uint32 {
	if headers.Port(ctx.Packet(), 34) == 53 { … }
```

A library has functions, types, constants and package-level variables: a lookup table, or a counter it keeps.
Its variables are laid out with the program's own and start out as they are declared, from constants, but
they are the library's: userland gets no field for them. What a library cannot have is what belongs to a
program: maps and channels, and `//bpf:` directives. Maps are named, not passed, so the code that uses a
map stays in the program, and hands a library what it found there. Generic functions work, and so do
methods. Packages from elsewhere, the standard library among them, are not compiled: of those only what
"The standard library" lists exists.

### defer

`defer` works for calls of functions and methods of the package, of function literals, and of kernel
functions:

```go
t := taskFromPid(pid)
if t == nil {
	return 0
}
defer taskRelease(t)
n := table[i] // may panic: the task is released all the same
```

- The arguments are evaluated at the `defer` statement, and the calls run last one first, as in Go.
- Deferred calls run when the function returns and when it panics. That is what makes it safe to hold a
  reference from a kernel function across code that can panic (section 5).
- A deferred call that panics makes the function panic; the calls deferred before it still run.
- A deferred call can change the function's result, if the result has a name: `func f() (n int)` with
  `defer func() { n++ }()` returns one more. With a panic there is no result to change, unless the deferred
  call recovers: see below.
- Not supported: `defer` in a loop, and `defer` of a helper or builtin directly (wrap it in a function).

Each `defer` statement costs a flag and room for its arguments on the stack.

### recover

A panic ends a program with result 0, which for XDP is "abort" and for a cgroup program "deny".
A deferred function that calls `recover` stops the panic, and the function returns its results as they are,
which the deferred function can set. That is how a program chooses what a panic means:

```go
//bpf:xdp
func Filter(ctx *bpf.XDP) (verdict int) {
	defer func() {
		if recover() != nil {
			verdict = bpf.XDPPass // a packet too short to look at is let through
		}
	}()
	pkt := ctx.Packet()
	if pkt[23] == 6 && binary.BigEndian.Uint16(pkt[36:]) == 22 {
		return bpf.XDPDrop
	}
	return bpf.XDPPass
}
```

- It works in any function, for its own panics and for those of the functions it calls.
- What `recover` gives is nil or not: there is no value in it to look at.
- `recover` only finds a panic in a function that was deferred, as in Go. Anywhere else it gives nil.
- A function with results that have no name returns zeros after a recovered panic, as in Go.

### Interfaces

An interface works over the types of your own package, with method calls, type switches and `x.(T)`:

```go
type handler interface {
	match(p []byte) bool
	verdict() uint32
}

type dropPort struct{ port uint16 }
type passAll uint8

func (d *dropPort) match(p []byte) bool { … }
func (d *dropPort) verdict() uint32     { return bpf.XDPDrop }
func (passAll) match([]byte) bool       { return true }
func (passAll) verdict() uint32         { return bpf.XDPPass }

func run(h handler, p []byte) uint32 {
	if h.match(p) {
		return h.verdict()
	}
	if d, ok := h.(*dropPort); ok {
		missed[d.port]++
	}
	return bpf.XDPPass
}
```

An interface value is two words: which type is in it, and the value. BPF cannot call a function that is only
known when the program runs, so `h.match(p)` is compiled as a comparison of the type with every type of the
package that is ever put into such an interface, and an ordinary call for each. A type switch and `x.(T)` are
comparisons too. With two or three types that is cheap; it is not a way to have fifty.

- **What goes in is a pointer or an integer**: `&d`, `passAll(0)`, a `uint32` of your own type. A struct does
  not, because Go would put a copy of it aside on the heap; pass its address.
- An interface value is a local variable, a parameter, a result or a field of a local struct. It cannot be
  kept in a map or a package-level variable, like any pointer.
- **A function cannot return an interface that holds the address of a local variable of its caller**, such as
  one of its parameters handed back: the kernel does not let a function leave a pointer to the stack in
  another function's frame, and the program is rejected when it is loaded (`cannot spill pointers to stack
into stack frame of the caller`). The address of a package-level variable or of a map value, and integers,
  can be returned.
- `==` and `!=` work, with `nil` and between two interface values. A method call on a nil interface, and
  `x.(T)` without the `ok` when it is not a `T`, are panics.
- Embedded interfaces, `any`, and asking for another interface (`x.(named)`) work.
- A method that is called through an interface cannot return a slice or a string.
- What `recover()` gives is an `any` that is nil or not; the value that was panicked with is not in it.

### Errors

An `error` is one word: nil, or a number that says which error it is. It can be a result, be passed on, and
be compared:

```go
var ErrNoPort = errors.New("port 0")

func port(s string) (uint16, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, ErrNoPort
	}
	return uint16(n), nil
}

switch _, err := port(s); {
case err == ErrNoPort: …
case errors.Is(err, strconv.ErrRange): …
case err != nil: …
}
```

- `errors.New` makes an error, and every place it is written is an error of its own. A package-level
  variable that is set to `errors.New(…)` where it is declared, and nowhere else, is how one is given a name;
  `err == ErrNoPort` and `errors.Is(err, ErrNoPort)` are the same thing here, since nothing wraps an error.
  The text is there for the Go that reads it; the kernel side keeps none of it.
- An `errors.New` inside a function gives the same error every time the function runs. In Go each is a new
  one, which only shows when two of them are compared with each other.
- The errors of `strconv` are `strconv.ErrSyntax` and `strconv.ErrRange` for `errors.Is`. In Go they are
  wrapped, so there `err == strconv.ErrRange` is false and here it is true.
- Error variables of the standard library, `io.EOF` and the like, can be returned and compared with.
- There is no `err.Error()`, no `fmt.Errorf`, no `errors.As`, and no error type of your own: an error is not
  an interface value with something in it. An error cannot be stored in a struct that goes into a map.
- `strconv.Atoi`, `strconv.ParseInt` and `strconv.ParseUint` give what Go gives, the nearest number that
  fits included. The base and the number of bits are constants, and base 0, which reads `0x` and the like
  off the text, is not there.

### Limits that are not about the language

- **Stack.** A function has 512 bytes of stack, and so does a chain of calls in total. Large structs belong in
  a map or a package-level variable. The compiler reports a function that does not fit.
- **Loops.** The verifier simulates every round of a loop with three clauses, so those need a bound it can
  see, and long ones (hundreds of thousands of instructions in total) are rejected. A `range` loop does not
  have that limit; see "Loops" in section 6.
- **Code size.** The compiler keeps values in four registers and on the stack; its output is larger than
  clang's.

## 7. Where behaviour differs from Go

The kernel side is real Go: it type-checks, and section 8 shows how to run it as an ordinary Go program. In
the kernel a few things behave differently.

- **Panics.** Where Go would panic (an index out of range, a division by zero, reading past the end of the
  packet, an explicit `panic`), the program stops and returns 0, wherever in the call chain that happens. For
  XDP, 0 is `XDPAborted`. An lsm program returns `-EPERM` instead, which refuses the operation. Nothing is
  printed.
- **Channel sends never block.** When the ring buffer is full the element is dropped. Use `select` with
  `default` to notice.
- **Map updates can fail silently**, for example when the map is full.
- **`m[k] = &v`** on a `map[K]*V` copies `v` into the map. Later changes to `v` do not reach the map; changes
  through a pointer returned by a lookup do.
- **`m[k]++` and `n++` are not atomic.** They are a read followed by a write, so two CPUs can lose an update.
  Use `sync/atomic` or a per-CPU map.
- **Array maps.** `v, ok := m[i]` gives `ok == true` for every index in range, and entries cannot be deleted.
- **LPM maps** match prefixes; the same code run as plain Go matches keys exactly.
- **Kernel struct reads.** A nil or bad pointer reads as zero. As plain Go, `bpf.CurrentTask` and `bpf.Arg`
  return nil.
- **`string(b)` does not copy.** The string is the bytes of `b`, and changes with them.
- **`strings.EqualFold` and `strings.TrimSpace`**, and the same in `bytes`, fold the case of the letters a to
  z and trim the white space of ASCII. Bytes that are not ASCII have to be the same to be equal, and are never
  white space.
- **Slices cannot grow.** `cap(s)` is `len(s)`, so `s[:n]` with `n` over the length panics where Go would
  allow it up to the capacity.
- **`println`** prints bools as 1 and 0.
- **Byte order.** Only little-endian machines are supported.

## 8. Debugging

### When the compiler rejects the code

Errors carry the source position and say what to use instead:

```
probe.go:23:2: goroutines are not supported in BPF
probe.go:31:9: a string cannot be stored in BPF; use a fixed-size byte array
```

### When the verifier rejects the program

`Load` returns the verifier's error. Print it with `%+v` to get the whole log, which quotes your Go source
next to the instructions:

```
; bump(ctx) @ reject.go:17
; ctx.IngressIfindex++ // the XDP context is read-only @ reject.go:8
24: (63) *(u32 *)(r9 +12) = r8
invalid bpf_context access off=12 size=4
```

The last lines name the problem; the source line above it says where. Common causes:

| Message                                                          | Usual cause                                                                                      |
| ---------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| `math between pkt pointer and register with unbounded min value` | a packet index the verifier cannot bound: mask it (`i & 63`) or compare it with a constant first |
| `invalid mem access 'scalar'` on a packet                        | a slice used after `AdjustHead` or `AdjustTail`: call `Packet()` again                           |
| `invalid bpf_context access`                                     | writing a read-only context field                                                                |
| `BPF program is too large` or `infinite loop detected`           | a three-clause loop without a small constant bound: make it a `range` loop                       |
| `combined stack size … Too large`                                | too much stack across a chain of calls                                                           |
| `unknown func`                                                   | a helper this program type may not call, or a kernel too old for it                              |

`go2bpf -dump dir` shows the assembly, and `zbpf.go` shows it with source lines.

### Printing

```go
bpf.Printf("pid %d comm %s flags 0x%x\n", pid, &comm, flags)
println("got here", n)
```

The output goes to the kernel's trace pipe:

```
sudo cat /sys/kernel/tracing/trace_pipe
```

or `rt.Trace()` from Go. `bpf.Printf` takes a constant format with `%d`, `%x`, `%X`, `%c`, `%v` for integers
and bools, `%s` for a pointer to a byte array holding a NUL-terminated string, and `%p`; widths and the flags
`0`, `-`, `+` and space work. At most three values per call. The pipe is shared by the whole machine and
printing is slow: remove it when done.

### Running the kernel side as plain Go

Because the kernel side is Go, it can run without a kernel. Package-level maps are Go maps, channels are Go
channels, variables are variables, and the context constructors build a context around test data:

```go
//go:build bpf

package main

func TestCount(t *testing.T) {
	pkt := make([]byte, 64)
	pkt[12], pkt[13], pkt[23] = 0x08, 0x00, 17
	if got := count(bpf.NewXDP(pkt)); got != bpf.XDPPass {
		t.Fatal(got)
	}
	if c := packets[Proto{EtherType: 0x0800, IPProto: 17}]; c == nil || c.Packets != 1 {
		t.Fatal(c)
	}
}
```

```
go test -tags bpf ./...
```

`bpf.NewXDP` and `bpf.NewSKB` wrap a packet; `AdjustHead` and `AdjustTail` work on it. Helpers that ask the
kernel something (`KtimeGetNs`, `GetCurrentPidTgid`, …) return zero, and kernel struct pointers are nil, so
logic that depends on them cannot be tested this way. `bpf.Printf` and `println` write to standard error.

gopls, `go vet` and other tools work on the kernel side when given `-tags bpf`.

## 9. Reference

### The standard library

Kernel code can import any package for its **constants and types**: `math.MaxUint32`, `syscall.AF_INET`,
`time.Second` are numbers by the time the compiler sees them, and so is `unsafe.Sizeof`. Of the **functions**
only the ones below exist, because the compiler turns each of them into instructions itself rather than
compiling its Go source. Calling anything else is a compile error: `strings.Split is not available in BPF`.
Package-level variables of other packages cannot be used either.

| Package                     | What works                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | Notes                                                                                                                                                  |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| builtin                     | `len`, `cap`, `copy`, `min`, `max`, `delete`, `clear`, `recover`, `print`, `println`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | `make` only with a constant length, or for a package-level map or channel; no `append`                                                                 |
| `cmp`                       | `cmp.Compare` and `cmp.Less` on integers and strings, `cmp.Or` on integers                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | `cmp.Or` does not pick between strings                                                                                                                 |
| `errors`                    | `errors.New`, `errors.Is`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | an error is nil or one of the errors it can be compared with; see "Errors"                                                                             |
| `unsafe`                    | `unsafe.Pointer` to see bytes as a struct, `unsafe.Sizeof`, `unsafe.Offsetof`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | section 4                                                                                                                                              |
| `encoding/binary`           | `binary.BigEndian.Uint16`, `binary.BigEndian.Uint32`, `binary.BigEndian.Uint64`, `binary.BigEndian.PutUint16`, `binary.BigEndian.PutUint32`, `binary.BigEndian.PutUint64`; `binary.LittleEndian.Uint16`, `binary.LittleEndian.Uint32`, `binary.LittleEndian.Uint64`, `binary.LittleEndian.PutUint16`, `binary.LittleEndian.PutUint32`, `binary.LittleEndian.PutUint64`; `binary.NativeEndian.Uint16`, `binary.NativeEndian.Uint32`, `binary.NativeEndian.Uint64`, `binary.NativeEndian.PutUint16`, `binary.NativeEndian.PutUint32`, `binary.NativeEndian.PutUint64`, `binary.PutUvarint`, `binary.PutVarint` | on slices of bytes, the packet included                                                                                                                |
| `encoding/hex`              | `hex.Encode`, `hex.EncodedLen`, `hex.DecodedLen`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | `Decode` has an error type of its own, which is not there                                                                                              |
| `encoding/ascii85`          | `ascii85.Encode`, `ascii85.MaxEncodedLen`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |                                                                                                                                                        |
| `hash/adler32`              | `adler32.Checksum`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |                                                                                                                                                        |
| `crypto/subtle`             | `subtle.ConstantTimeCompare`, `subtle.ConstantTimeByteEq`, `subtle.ConstantTimeEq`, `subtle.ConstantTimeSelect`, `subtle.ConstantTimeLessOrEq`, `subtle.ConstantTimeCopy`                                                                                                                                                                                                                                                                                                                                                                                                                                    | comparing secrets without the time it takes giving them away                                                                                           |
| `math/bits`                 | `bits.ReverseBytes` for 16, 32 and 64 bits; `bits.OnesCount`, `bits.Len`, `bits.LeadingZeros`, `bits.TrailingZeros`, `bits.RotateLeft` and `bits.Reverse`, each also for 8, 16, 32 and 64 bits (`bits.OnesCount32`); `bits.Add`, `bits.Sub` and `bits.Mul`, also for 32 and 64 bits                                                                                                                                                                                                                                                                                                                          |                                                                                                                                                        |
| `math/rand`, `math/rand/v2` | `rand.Uint32`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | the kernel's generator                                                                                                                                 |
| `strconv`                   | `strconv.Atoi`, `strconv.ParseInt`, `strconv.ParseUint`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      | the base and the number of bits are constants; no base 0                                                                                               |
| `strings`                   | `strings.HasPrefix`, `strings.HasSuffix`, `strings.Index`, `strings.IndexByte`, `strings.LastIndexByte`, `strings.Contains`, `strings.Compare`, `strings.EqualFold`, `strings.Cut`, `strings.TrimPrefix`, `strings.TrimSuffix`, `strings.TrimSpace`, `strings.LastIndex`, `strings.IndexAny`, `strings.ContainsAny`, `strings.Count`, `strings.Trim`, `strings.TrimLeft`, `strings.TrimRight`                                                                                                                                                                                                                | none makes a new string; `EqualFold` and `TrimSpace` know ASCII only; a set of characters is a constant; section 4                                     |
| `bytes`                     | `bytes.Equal`, `bytes.HasPrefix`, `bytes.HasSuffix`, `bytes.Index`, `bytes.IndexByte`, `bytes.LastIndexByte`, `bytes.Contains`, `bytes.Compare`, `bytes.EqualFold`, `bytes.Cut`, `bytes.TrimPrefix`, `bytes.TrimSuffix`, `bytes.TrimSpace`, `bytes.LastIndex`, `bytes.IndexAny`, `bytes.ContainsAny`, `bytes.Count`, `bytes.Trim`, `bytes.TrimLeft`, `bytes.TrimRight`, `bytes.IndexFunc`                                                                                                                                                                                                                    | the same, for slices of bytes                                                                                                                          |
| `slices`                    | `slices.Index`, `slices.Contains`, `slices.Equal`, `slices.Reverse`, `slices.Min`, `slices.Max`, `slices.Sort`, `slices.BinarySearch`, `slices.IndexFunc`, `slices.ContainsFunc`, `slices.EqualFunc`, `slices.MinFunc`, `slices.MaxFunc`, `slices.BinarySearchFunc`, `slices.Compare`, `slices.CompareFunc`, `slices.IsSorted`, `slices.IsSortedFunc`, `slices.Compact`                                                                                                                                                                                                                                      | on slices of integers; `Min` and `Max` of an empty slice panic; `Sort` is for small arrays; the `Func` ones are given a function or a function literal |
| `sort`                      | `sort.Search`, `sort.SearchInts`, `sort.Ints`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | `Ints` is for small arrays, like `slices.Sort`                                                                                                         |
| `sync/atomic`               | `atomic.Add`, `atomic.And`, `atomic.Or`, `atomic.Load`, `atomic.Store`, `atomic.Swap` and `atomic.CompareAndSwap`, each for `Int32`, `Int64`, `Uint32`, `Uint64` and `Uintptr` (`atomic.AddUint64`)                                                                                                                                                                                                                                                                                                                                                                                                          | on package-level variables and on values in maps                                                                                                       |
| `sync/atomic`               | the types `atomic.Int32`, `atomic.Int64`, `atomic.Uint32`, `atomic.Uint64`, `atomic.Uintptr` with their methods `Add`, `And`, `Or`, `Load`, `Store`, `Swap`, `CompareAndSwap`                                                                                                                                                                                                                                                                                                                                                                                                                                |                                                                                                                                                        |
| `sync`                      | the type `sync.Mutex` with its methods `Lock` and `Unlock`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | in a map value only; see "A lock in a map value" in section 3                                                                                          |
| `time`                      | `time.Duration.Nanoseconds`, `time.Duration.Microseconds`, `time.Duration.Milliseconds`, `time.Duration.Truncate`, `time.Duration.Round`, `time.Duration.Abs`; `time.AfterFunc`, and the type `time.Timer` with its methods `Stop` and `Reset`                                                                                                                                                                                                                                                                                                                                                               | whole numbers; `Seconds`, `Minutes` and `Hours` are floating point. A timer of the kernel: see "Timers" in section 3                                   |
| `unicode/utf8`              | `utf8.RuneLen`, `utf8.ValidRune`, `utf8.RuneStart`, `utf8.FullRune`, `utf8.DecodeRune`, `utf8.DecodeRuneInString`, `utf8.EncodeRune`, `utf8.RuneCount`, `utf8.RuneCountInString`, `utf8.Valid`, `utf8.ValidString`, `utf8.DecodeLastRune`, `utf8.DecodeLastRuneInString`, `utf8.FullRuneInString`                                                                                                                                                                                                                                                                                                            | see "net/netip and unicode/utf8" below                                                                                                                 |
| `unicode/utf16`             | `utf16.IsSurrogate`, `utf16.DecodeRune`, `utf16.EncodeRune`, `utf16.RuneLen`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |                                                                                                                                                        |
| `unicode`                   | `unicode.IsControl`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | the others look in tables that are reached through pointers: compare with the ranges of ASCII                                                          |
| `net/netip`                 | `netip.AddrFrom4`, `netip.AddrFrom16`, `netip.IPv4Unspecified`, `netip.IPv6Unspecified`, `netip.IPv6Loopback`, `netip.IPv6LinkLocalAllNodes`, `netip.PrefixFrom`, `netip.AddrPortFrom`                                                                                                                                                                                                                                                                                                                                                                                                                       | no zones, no text; see "net/netip and unicode/utf8" below                                                                                              |
| `net/netip`                 | the type `netip.Addr` with its methods `IsValid`, `Is4`, `Is6`, `Is4In6`, `BitLen`, `Unmap`, `As4`, `As16`, `Compare`, `Less`, `Next`, `Prev`, `Prefix`, `IsUnspecified`, `IsLoopback`, `IsMulticast`, `IsPrivate`, `IsGlobalUnicast`, `IsLinkLocalUnicast`, `IsLinkLocalMulticast`, `IsInterfaceLocalMulticast`                                                                                                                                                                                                                                                                                             | a key or a value in a map, and a package-level variable                                                                                                |
| `net/netip`                 | the type `netip.Prefix` with its methods `Addr`, `Bits`, `IsValid`, `IsSingleIP`, `Masked`, `Contains`, `Overlaps`; the type `netip.AddrPort` with `Addr`, `Port`, `IsValid`, `Compare`                                                                                                                                                                                                                                                                                                                                                                                                                      |                                                                                                                                                        |

What people reach for and do not find, and what to write instead:

| Not there                                                                                                                                | Instead                                                                                                                                            |
| ---------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| `fmt`, `log`                                                                                                                             | `bpf.Printf`, `println`; in an iterator `bpf.SeqPrintf`; into an array `bpf.Sprintf`                                                               |
| `strings.Split`, `Fields`, `Join`, `Replace`, `ToUpper`, `ToLower`, `Builder`, `+` on strings, `strconv.Itoa` and the other ways to text | nothing makes a new string. Take a string apart with `Cut` and `Index`; `copy` into an array to change text; `bpf.Sprintf` writes numbers into one |
| `strings.IndexRune`, `IndexFunc`, `LastIndexAny`, `TrimFunc`                                                                             | a loop over the bytes                                                                                                                              |
| `binary.Read`, `binary.Write`, `binary.Size`                                                                                             | the `Uint` and `PutUint` functions, or a struct over the bytes with `unsafe.Pointer`                                                               |
| `binary.Uvarint`, `binary.Varint`                                                                                                        | a loop over the bytes: the verifier does not follow the one of the standard library                                                                |
| `bits.Div`, `bits.Rem`                                                                                                                   | `/` and `%` on 64 bits                                                                                                                             |
| `time.Now`, `time.Since`, `time.Sleep`, `time.NewTimer`, `time.Tick`                                                                     | `bpf.KtimeGetNs()` for the time; `time.AfterFunc` for later; `time.Duration` and its constants are fine                                            |
| `maps`, `sort.Slice`, `slices.SortFunc`, `slices.Insert`, slices of structs or strings                                                   | loops                                                                                                                                              |
| `errors.As`, `fmt.Errorf`, `err.Error()`                                                                                                 | an error is nil or a number: compare it with `==` or `errors.Is`                                                                                   |
| `math` functions, `float64`                                                                                                              | nothing: BPF has no floating point                                                                                                                 |
| `sync.RWMutex`, `sync.Once`, `sync.WaitGroup`, a `sync.Mutex` in a variable                                                              | a `sync.Mutex` in a map value, `sync/atomic`, or a per-CPU map                                                                                     |

### net/netip and unicode/utf8

Both are imported as in any Go program, `import "net/netip"`. Some notes on each.

**unicode/utf8.** What is in the table gives what the standard library gives, for bytes that are not UTF-8
too. `RuneCount` and `Valid` are loops over all of the text: in the kinds of program where a `range` loop is
compiled to the kernel's iterator (section 4) that is any length, in the others the verifier follows every
byte and long text is too much for it. There is no `range` over a string yet, and nothing that makes a string.

**net/netip.** A `netip.Addr` is 24 bytes, a `netip.Prefix` and a `netip.AddrPort` 32, and in a kernel program
they are plain values: a key or a value of a map, a field of a struct that is one, a package-level variable.

```go
var seen = make(map[netip.Addr]uint64, 4096)

src := netip.AddrFrom4([4]byte(pkt[26:30]))
if !src.IsPrivate() {
	seen[src]++
}
```

- `[4]byte(pkt[26:30])` and `[16]byte(…)`, the conversion of a slice to an array, is how the bytes of the
  packet become an address.
- The types are the same on both sides: `objs.Seen.Get(addr)`, `Put` and `All` take and give ordinary
  `netip.Addr`s, also inside structs, and an address in an event arrives as one.
- There are no zones (`fe80::1%eth0`): an address that has one loses it on the way to the kernel.
- Nothing with text is there: `ParseAddr`, `String`, `MustParseAddr`. Parse in userland and put the address
  in a map or a variable. A package-level variable cannot be initialised with an address, as that is a call
  of a function; set it from userland with `objs.Local.Store(…)`.
- **Mind the stack.** Every function that is given an `Addr` has a copy of it, and BPF has 512 bytes of stack
  for a whole chain of calls. A function that juggles several addresses and prefixes and then calls two
  levels down is over it, and the kernel says `combined stack size of N calls is … Too large`. Keep such
  functions small, and pass `*netip.Addr` between your own.

### Directives

`go2bpf -directives` prints this list with a line on each.

On a function, as listed in section 2: `xdp`, `tc`, `socket_filter`, `cgroup_skb`, `cgroup_sock_addr`,
`sockops`, `sk_msg`, `sk_lookup`, `iter`, `tracepoint`,
`raw_tracepoint`, `tp_btf`, `kprobe`, `kretprobe`, `fentry`, `fexit`, `lsm`, `uprobe`, `uretprobe`,
`perf_event`.

On a package-level map: `lru`, `percpu`, `array`, `lpm`, `bloom`.

On a package-level channel: `queue`, `stack`.

On a function that stands for a function of the kernel: `kfunc [name]`.

On a function the kernel is to verify on its own: `global`.

On a struct type: `kernel name`.

Anywhere in the package: `license X`.

### Package bpf: helpers

| Function                                                              | Returns                                                         |
| --------------------------------------------------------------------- | --------------------------------------------------------------- |
| `KtimeGetNs()`, `KtimeGetBootNs()`, `KtimeGetCoarseNs()`              | time since boot in nanoseconds                                  |
| `Jiffies64()`                                                         | the kernel's jiffies counter                                    |
| `GetCurrentPidTgid()`                                                 | `tgid<<32 \| pid` (process id in the high half)                 |
| `GetCurrentUidGid()`                                                  | `gid<<32 \| uid`                                                |
| `GetCurrentComm(&buf)`                                                | fills a `[16]byte` with the task's name                         |
| `CString(b)`                                                          | the bytes of `b` before its first zero, as a string             |
| `GetCurrentCgroupID()`, `GetCurrentAncestorCgroupID(level)`           | cgroup v2 ids                                                   |
| `GetSmpProcessorID()`, `GetNumaNodeID()`                              | where the program runs                                          |
| `CurrentTask[T]()`                                                    | the current `task_struct` as a `//bpf:kernel` struct            |
| `Arg[T](ctx, i)`                                                      | a typed pointer argument (fentry, fexit, tp_btf, lsm)           |
| `EPERM`, `EACCES`                                                     | what an lsm program returns to refuse                           |
| `KernelPointer[T](addr)`                                              | an address as a pointer to a `//bpf:kernel` struct              |
| `ProbeReadKernel(&dst, addr)`, `ProbeReadUser(&dst, addr)`            | copies memory into `dst`                                        |
| `CopyFromUser(&dst, addr)`                                            | the same, waiting for the memory if need be; sleepable programs |
| `SkbLoad(ctx, offset, &dst)`                                          | copies bytes of the packet into `dst`                           |
| `MsgRedirect(ctx, m, key, flags)`, `SkAssign(ctx, m, key, flags)`     | hand a message, or an incoming connection, to a socket in a map |
| `SeqWrite(ctx, &v)`, `SeqPrintf(ctx, format, values…)`, `SeqNum(ctx)` | the output of an iterator program                               |
| `ProbeReadKernelStr(&dst, addr)`, `ProbeReadUserStr(&dst, addr)`      | copies a NUL-terminated string                                  |
| `StackID(ctx, &stacks, flags)`                                        | the id of the current stack trace                               |
| `SendSignal(sig)`                                                     | sends a signal to the current task                              |
| `Redirect(ifindex, flags)`                                            | the verdict that sends the packet out of another interface      |
| `ports.Redirect(slot, fallback)` on a `DevMap`, `CPUMap`, `XSKMap`    | the same through a map; see "Redirecting packets"               |
| `Printf(format, values…)`                                             | debug output                                                    |
| `Sprintf(&buf, format, values…)`                                      | text in an array of bytes; the number of bytes                  |

Which helpers a program may call depends on its type; the verifier says `unknown func` otherwise. The tracing
helpers (pid, comm, task, probe reads, stacks) are for tracing programs; `Redirect` is for XDP and TC.

### Package bpf: contexts

| Type                       | Fields and methods                                                                              |
| -------------------------- | ----------------------------------------------------------------------------------------------- |
| `XDP`                      | `Packet()`, `AdjustHead`, `AdjustTail`, `IngressIfindex`, `RxQueueIndex`, `EgressIfindex`       |
| `SKB`                      | `Packet()`, `Len`, `Mark`, `Priority`, `Protocol`, `Ifindex`, `IngressIfindex`, `Hash`, `CB`, … |
| `SockAddr`                 | `UserFamily`, `UserIP4`, `UserIP6`, `UserPort`, `Family`, `Type`, `Protocol`                    |
| `SyscallEnter`             | `ID`, `Args`                                                                                    |
| `SyscallExit`              | `ID`, `Ret`                                                                                     |
| `RawTracepoint`, `Tracing` | `Args`                                                                                          |
| `LSM`                      | the same type as `Tracing`: `Args`                                                              |
| `Regs`                     | the registers of the architecture                                                               |
| `PerfEvent`                | `Regs`, `SamplePeriod`, `Addr`                                                                  |

### Package rt: the userland side

| Type or function                                    | Use                                                                                   |
| --------------------------------------------------- | ------------------------------------------------------------------------------------- |
| `Map[K, V]`                                         | `Get`, `Put`, `Delete`, `All`, `Raw`                                                  |
| `PerCPUMap[K, V]`                                   | the same with one value per CPU; `CPUs`                                               |
| `Sum(values)`                                       | adds up per-CPU counters                                                              |
| `Var[T]`                                            | `Load`, `Store`                                                                       |
| `Storage[V]`                                        | a map keyed by a kernel object: `Get(fd)`, `Put`, `Delete`, `Process(pid)`, `File(f)` |
| `PidFD(pid)`                                        | a descriptor that names a process in a `Storage` of tasks                             |
| `StackMap`                                          | `Lookup(id)`, `Delete(id)`                                                            |
| `Queue[T]`                                          | a `//bpf:queue` or `//bpf:stack` channel: `Push`, `Pop`, `Peek`                       |
| `Bloom[K]`                                          | a `//bpf:bloom` set: `Add`, `Has`                                                     |
| `MapOfMaps[K, K2, V]`                               | `New(k, size)`, `Put`, `Get`, `Delete`                                                |
| `ProgArray`                                         | an array of programs: `Set(slot, prog)`, `Clear(slot)`                                |
| `Trace()`                                           | opens the trace pipe                                                                  |
| `AttachProfile(prog, hz)`                           | attaches a perf event program to a CPU clock                                          |
| `AttachSocket(prog, conn)`                          | attaches a socket filter to a socket                                                  |
| `OpenIter(prog)`, `Records[T](r, &err)`             | runs an iterator program and reads what it writes                                     |
| `SockMap[K]`                                        | a map of sockets: `Put(k, conn)`, `Delete(k)`                                         |
| `AttachSockMap(prog, m, type)`, `AttachNetNS(prog)` | attach an sk_msg and an sk_lookup program                                             |

`Raw()` gives the underlying cilium/ebpf map for anything these do not cover.

### Kernel versions

The compiler targets recent kernels. Features and the first Linux release that has them:

| Feature                                                                     | Linux                                                                            |
| --------------------------------------------------------------------------- | -------------------------------------------------------------------------------- |
| ring buffers (channels)                                                     | 5.8                                                                              |
| package-level variables                                                     | 5.5                                                                              |
| kernel struct access, fentry, fexit, tp_btf                                 | 5.5, with BTF                                                                    |
| `atomic.Swap`, `CompareAndSwap`, `And`, `Or`, and `Add` used for its result | 5.12                                                                             |
| tcx attach (`//bpf:tc`)                                                     | 6.6                                                                              |
| `range` loops as the kernel's iterator                                      | 6.4; on older kernels the program does not load                                  |
| `range` over a map                                                          | 5.13                                                                             |
| maps of sockets, `//bpf:sk_msg`; `//bpf:sk_lookup`                          | 4.17; 5.9                                                                        |
| `//bpf:iter`, sleepable programs (`.s`)                                     | 5.8 and 5.10; sleepable uprobes 6.0                                              |
| `//bpf:lsm`                                                                 | 5.7, with `CONFIG_BPF_LSM` and `bpf` in `lsm=`                                   |
| maps keyed by a kernel object                                               | 5.11 for tasks, 6.2 for cgroups; see section 3                                   |
| `//bpf:global` functions                                                    | 5.12; with the context of a tracepoint, tp_btf, fentry, fexit or lsm program 6.8 |
| queues and stacks, maps of maps, redirect maps                              | 4.20 or older                                                                    |
| `//bpf:bloom`                                                               | 5.16                                                                             |
| arrays of programs called from a program with other functions               | 5.10 on amd64, 6.0 on arm64                                                      |
| kernel functions (`//bpf:kfunc`)                                            | 5.13; most of them are newer, the number iterator is 6.4                         |

The tests have been run on Linux 6.18 on amd64. Other kernels and arm64 are covered by the CI workflow but had
not been run when this was written.
