# go2bpf

Write the kernel side of an eBPF program in Go. `go2bpf` compiles it straight to eBPF instructions
and generates the userland loader. There is no C, no clang and no LLVM: the pipeline is `go/types` → `go/ssa`
→ `cilium/ebpf/asm`.

This is a prototype. It compiles and runs the examples and tests below on a real kernel; see [Limits](#limits)
for what it does not do yet.

## What it looks like

Kernel side, in a file tagged `//go:build bpf`:

```go
//go:build bpf

package main

import (
	"sync/atomic"

	"github.com/miekg/bpf/bpf"
)

// The fields of the kernel's task_struct that this program reads. Offsets
// come from the running kernel when the program is loaded.
//
//bpf:kernel task_struct
type task struct {
	Tgid       int32
	RealParent *task
}

var (
	execs  = make(map[uint32]uint64, 4096) // becomes a BPF hash map
	events = make(chan Event, 1024)        // becomes a BPF ring buffer

	total uint64 // shared memory: userland reads it
	quiet bool   // shared memory: userland sets it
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
	bpf.ProbeReadUserStr(&ev.File, ctx.Args[0])
	events <- ev
	return 0
}
```

Userland, in a file tagged `//go:build !bpf`, uses what `go2bpf` generated:

```go
objs, err := Load()            // loads programs and maps, runs the verifier
objs.Quiet.Store(false)        // a kernel-side variable
tp, err := objs.AttachExecve() // attaches to the tracepoint

for ev := range objs.Events {  // a real <-chan Event
	fmt.Println(ev.Pid, ev.PPid)
}
for uid, n := range objs.Execs.All() { // typed map view
	fmt.Println(uid, n)
}
fmt.Println(objs.Total.Load())
```

`Event` is declared once, in a file without a build tag, and is the same type on both sides.

## Layout of a package

| File       | Build tag         | Contents                                                       |
| ---------- | ----------------- | -------------------------------------------------------------- |
| `probe.go` | `//go:build bpf`  | maps, channels, variables and `//bpf:` functions               |
| `types.go` | none              | types shared by kernel and userland                            |
| `main.go`  | `//go:build !bpf` | your userland code, with the `go:generate` line                |
| `zbpf.go`  | `//go:build !bpf` | generated: `Load`, `Objects`, attach helpers, the instructions |

Generate with:

```go
//go:generate go run github.com/miekg/bpf/cmd/go2bpf
```

`go2bpf -dump dir` prints the assembly, the variable layout and the kernel field relocations instead.

Because the kernel side is plain Go, the usual tools work on it with `-tags bpf`: gopls, `go vet`, and `go
test`. `examples/xdpcount/probe_test.go` unit-tests an XDP program with no kernel involved.

## How Go constructs map to BPF

| Go                                                                                                                 | BPF                                                                                                                           |
| ------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------- |
| `var m = make(map[K]V, n)` at package level                                                                        | hash map with `n` entries (`//bpf:lru` above it for an LRU map), with BTF for key and value                                   |
| `//bpf:percpu` above a map                                                                                         | per-CPU hash map: every CPU has its own value, so `m[k]++` never loses a count                                                |
| `var m = map[*task]*V{}` with `task` a `//bpf:kernel task_struct` (or `sock`, `cgroup`, `inode`)                   | task (socket, cgroup, inode) storage: the kernel keeps the value with the object and frees it with it                         |
| `v := m[k]`, `v, ok := m[k]`                                                                                       | `bpf_map_lookup_elem`; a missing key gives the zero value, as in Go                                                           |
| `m[k] = v`, `m[k]++`, `delete(m, k)`                                                                               | `bpf_map_update_elem`, `bpf_map_delete_elem`                                                                                  |
| `map[K]*V`: `p := m[k]; if p != nil { p.N++ }`                                                                     | the pointer into the map value; the nil check is the one the verifier demands                                                 |
| `var ch = make(chan T, n)`                                                                                         | ring buffer sized for `n` records                                                                                             |
| `ch <- v`                                                                                                          | `bpf_ringbuf_output`                                                                                                          |
| `select { case ch <- v: default: }`                                                                                | same, with `default` taken when the buffer is full                                                                            |
| `var n uint64`, `var conf struct{...}`, `var hist [8]uint32` at package level                                      | global data: one array map, accessed directly by the program and memory-mapped by userland                                    |
| `//bpf:kernel task_struct` on a struct, then `p.Field`                                                             | `bpf_probe_read_kernel` at a field offset resolved from kernel BTF at load time                                               |
| structs, arrays, pointers to locals                                                                                | stack memory with Go's own layout                                                                                             |
| `a == b`, `a != b` on structs and arrays                                                                           | field-by-field comparison in memory; padding is ignored, as in Go                                                             |
| `pkt := ctx.Packet()`, `pkt[i]`, `pkt[a:b]`, `len(pkt)`                                                            | packet access; Go's bounds check becomes the `data_end` check                                                                 |
| `binary.BigEndian.Uint16(pkt[12:14])` and friends                                                                  | bounds-checked load plus byte swap                                                                                            |
| `binary.BigEndian.PutUint16(pkt[12:], x)` and friends                                                              | byte swap plus bounds-checked store                                                                                           |
| `atomic.AddUint64(&x, 1)`                                                                                          | atomic add instruction                                                                                                        |
| `rand.Uint32()`                                                                                                    | `bpf_get_prandom_u32`                                                                                                         |
| calling another function in the package, with several results or structs by value                                  | BPF-to-BPF call; results that do not fit a register are stored in the caller's frame                                          |
| `if`, `for`, `switch`, `&&`, `                                                                                     |                                                                                                                               | `   | jumps; loops must be bounded for the verifier |
| a run-time panic (index out of range, division by zero)                                                            | the program returns 0, which is `XDP_ABORTED` for XDP                                                                         |
| `//bpf:xdp`, `//bpf:tracepoint group/name`, `//bpf:raw_tracepoint name`, `//bpf:kprobe sym`, `//bpf:kretprobe sym` | program type and attach point                                                                                                 |
| `//bpf:fentry func`, `//bpf:fexit func`, `//bpf:tp_btf name`                                                       | BTF-typed tracing programs: arguments are typed, kernel struct fields are plain loads                                         |
| `//bpf:lsm hook`                                                                                                   | a security hook: the program returns 0 to allow the operation or a negative errno (`bpf.EPERM`) to refuse it; a panic refuses |

Integer semantics follow Go, not C: fixed-width wraparound, signed and unsigned comparisons, shifts by 64 or
more, division by zero.

Go that cannot work is rejected at compile time with its source position, for example `probe.go:23:2:
goroutines are not supported in BPF`.

## Package-level variables

A package-level variable of integer, bool, array or struct type that kernel code uses is placed in one array
map (`pkgdata`). The program reads and writes it with direct memory accesses, no helper call. Userland gets an
`*rt.Var[T]` per variable in `Objects`, backed by a memory mapping of the same map, so `Load` and `Store` are
plain memory accesses too.

Initial values must be built from constants: a constant expression (`var limit uint8 = 7`), or an array or
struct literal of constants, nested as deep as needed. That makes lookup tables straightforward: `var weights
= [4]uint32{1, 10, 100, 1000}`. Variables are a good fit for counters and for configuration set by userland.

## Kernel structs

Declare a Go struct with the fields you need and mark it with the kernel struct's name:

```go
//bpf:kernel task_struct
type Task struct {
	Pid        int32            // matched to the kernel field "pid"
	ProcessID  int32 `bpf:"tgid"` // explicit kernel name
	Comm       [16]byte
	RealParent *Task            // matched to "real_parent"
}

task := bpf.CurrentTask[Task]()
parent := task.RealParent.ProcessID
```

- A field is matched by name: the `bpf:"..."` tag, or the Go name in snake_case. Fields inside anonymous
  structs and unions are found as in C.
- The Go struct's own layout is ignored. For every field access the compiler records a relocation, and the
  generated `Load` looks the field offset up in the running kernel's BTF (`/sys/kernel/btf/vmlinux`). One
  compiled program therefore follows the struct layout of whatever kernel it is loaded on.
- `Load` fails with a clear error if the kernel has no such field, or if the field's size differs from the Go
  field's.
- Reads use `bpf_probe_read_kernel`, as BCC does for `task->real_parent->tgid`, so they work in every tracing
  program type. A bad pointer reads as zero. Kernel memory is read-only.
- `bpf.CurrentTask[T]()` gives the current task; `bpf.KernelPointer[T](addr)` turns an address from a register
  or tracepoint argument into a pointer.

### Direct loads in fentry, fexit and tp_btf programs

In these program types the kernel knows the type of every argument, and the verifier tracks pointers to kernel
structs. The context is `*bpf.Tracing`:

```go
//bpf:kernel open_how
type OpenHow struct{ Flags, Mode uint64 }

// long do_sys_openat2(int dfd, const char __user *filename, struct open_how *how)
//
//bpf:fentry do_sys_openat2
func open(ctx *bpf.Tracing) int {
	dfd := int32(ctx.Args[0])           // integer argument
	how := bpf.Arg[OpenHow](ctx, 2)     // pointer argument, typed
	flags := how.Flags                  // one load instruction
	...
}
```

Reading a field through `bpf.Arg`, through `bpf.CurrentTask`, or through a pointer loaded from such a struct
(`task.RealParent.Tgid`) compiles to a load instruction whose offset is filled in at load time, with no helper
call. The compiler falls back to `bpf_probe_read_kernel` where the verifier would not know the pointer's type:
arrays, run-time indexes, pointers passed to another function, and `bpf.KernelPointer`. An fexit program finds
the function's result after its arguments, here `ctx.Args[3]`.

This is the same idea as CO-RE, done by the Go loader. It is not libbpf's `.BTF.ext` relocation format, and it
covers field offsets only.

## Packet headers as structs

A header can be read through a struct, the way C programs do it:

```go
type ethhdr struct {
	dst, src [6]byte
	proto    uint16 // big-endian
}

eth := (*ethhdr)(unsafe.Pointer(&pkt[0]))
if bits.ReverseBytes16(eth.proto) == 0x0800 {
	ip := (*iphdr)(unsafe.Pointer(&pkt[14]))
	ip.ttl--
}
```

The cast itself compiles to nothing. `eth` stays "the packet at offset 0", so each field access is a packet
access with its own bounds check, exactly as `pkt[12]` would be, and reading past the end of the packet ends
the program like any other out-of-range index. The offset may be computed at run time (`&pkt[14+ihl]`). When
such a pointer is passed to a function, the whole struct is checked at that point. `bits.ReverseBytes16`, `32`
and `64` compile to the byte swap instruction and play the role of `ntohs` and `ntohl`. Run as plain Go the
same code works on the test packet's memory.

## Loops and range

`for i := range n`, `for i, v := range arr` (an array value, a pointer to an array, or a package-level table)
and `for i, b := range pkt[a:b]` all work. A `range` loop is compiled to the kernel's number iterator, which
the verifier checks once whatever the number of rounds; a loop with three clauses it follows round by round.
See "Loops" in the manual. A loop over the packet needs a limit: `range pkt[:n]`, or
`i < len(pkt) && i < 64`. A plain `range pkt` is rejected by the verifier.

`for k, v := range m` over a map works in the kernel as well: the body becomes a function that the kernel
calls for every entry (`bpf_for_each_map_elem`), and still reads and writes the variables around it. See
"Going through a map in the kernel" in the manual.

Arrays can be sliced too, wherever they are: `buf[:]`, `buf[a:b]`, `copy`, `len`, and slices as function
parameters and results all work. See the manual, section 4.

Strings are slices of bytes that cannot be written to: constants, `string(b)` of a slice of the packet or of
an array, `==`, `switch`, indexing, slicing, and what `strings` has for searching, comparing, trimming and
cutting work. Building strings does not.

## Where BPF differs from Go

- `ch <- v` never blocks: when the ring buffer is full the event is dropped. Use the `select` form to notice.
- `m[k] = v` can fail silently when the map is full.
- `m[k] = &v` on a `map[K]*V` copies `v` into the map; later changes to `v` do not reach the map. Changes
  through a pointer returned by a lookup do.
- `m[k]++` and `n++` are a read followed by a write, so concurrent CPUs can lose counts. Use `atomic.Add` or a
  `//bpf:percpu` map when that matters.
- A `//bpf:percpu` map behaves like any other map in kernel code, but each CPU sees its own values. Userland
  gets an `*rt.PerCPUMap[K, V]`, whose `Get` and `All` return one value per CPU; `rt.Sum` adds up counters.
  Run as plain Go, it is an ordinary map with a single value per key.
- Reading through a nil or bad kernel pointer gives zero instead of a panic.
- As plain Go, `bpf.CurrentTask` returns nil, so code that reads kernel structs cannot be unit-tested without
  a kernel.

## Code generation

Scalar values are kept in the callee-saved registers R6-R9 where a linear-scan register allocator finds room
(`compiler/regalloc.go`); everything else lives on the stack, with slots reused once a value is dead. Operands
are used in place, jumps to the next block are dropped, and repeated packet bounds checks within a block are
skipped. Compared with the first version, which kept every value on the stack, programs are 20 to 30 percent
smaller. They are still larger than clang's output: packet slices, structs and values that do not get one of
the four registers go through memory.

## Source lines in verifier errors

Every program is loaded with BTF line and function information, so when the verifier rejects a program its log
quotes the Go line it was working on:

```
; bump(ctx) @ reject.go:17
; func bump(ctx *bpf.XDP) { @ reject.go:7
; ctx.IngressIfindex++ // the XDP context is read-only @ reject.go:8
24: (63) *(u32 *)(r9 +12) = r8
invalid bpf_context access off=12 size=4
```

Print a load error with `%+v` to see the whole log. The generated `zbpf.go` carries the same lines as comments
between the instructions, and the function names show up in `bpftool prog` and in stack traces.

## Limits

Not supported yet: strings that are built or stored (comparing, slicing, searching, trimming and cutting them
works), floating point, `append`, interfaces, function values (a function literal can use the variables around
it, but must be called or deferred where it is made; an array of programs is the exception), goroutines,
`recover`, `defer` in a loop, and the standard library but for a short list (the manual has it, in section 6).
A `range` over a map cannot be nested in another one. Kernel struct access cannot read bitfields or kernel
module types, functions of kernel modules cannot be called, and there is no check for a field's existence
other than failing the load.

A function with many live values can exceed BPF's 512-byte stack; the compiler reports that. Targets are
assumed little-endian and 64-bit. Global data needs Linux 5.5 or later.

## Trying it

```
go mod tidy                      # fetches cilium/ebpf and x/tools
go generate ./examples/...
go build ./examples/hello     && sudo ./hello
go build ./examples/execsnoop && sudo ./execsnoop
go build ./examples/syscount  && sudo ./syscount
go build ./examples/systime   && sudo ./systime
go build ./examples/xdpcount  && sudo ./xdpcount lo
go build ./examples/mmsgcount && sudo ./mmsgcount
go build ./examples/tasks     && sudo ./tasks
go build ./examples/tcplife   && sudo ./tcplife
go build ./examples/portrange && sudo ./portrange    # then: nc 127.0.0.1 7042
go build ./examples/xdpblock  && sudo ./xdpblock lo 192.0.2.7
sudo go test ./compiler ./rt     # loads programs into the running kernel
```

The compiler tests need root. They compile each test package and load it, which runs the kernel verifier.
Beyond that:

- `arith` and `maps` run the same Go function both in the kernel and as plain Go on random packets, then
  require identical results, map contents, channel events and package-level variables.
- `kernel` reads `pid`, `tgid`, `comm` and `real_parent->tgid` of the current task and compares them with what
  the operating system reports.
- `panics` checks that out-of-range indexes, division by zero and short packets end the program with 0.

The module path `github.com/miekg/bpf` is a placeholder. To rename it, change `go.mod`, the imports, and the
constants `BPFPkg` (compiler/compiler.go) and `rtPkg` (compiler/emit.go).

## Layout of this repository

| Path             | Contents                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| ---------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cmd/go2bpf`     | the command                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `compiler`       | loading (`compiler.go`), code generation (`gen.go`, `calls.go`), register allocation (`regalloc.go`), the userland file (`emit.go`)                                                                                                                                                                                                                                                                                                                                                                        |
| `bpf`            | kernel-side API: context types and helpers, as plain Go stubs                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `rt`             | userland runtime: `Map[K, V]`, `Chan[T]`, `Var[T]`, kernel field relocation, BTF from Go types                                                                                                                                                                                                                                                                                                                                                                                                             |
| `compiler`       | loading (`compiler.go`), code generation (`gen.go`, `calls.go`), register allocation (`regalloc.go`), the userland file (`emit.go`)                                                                                                                                                                                                                                                                                                                                                                        |
| `bpf`            | kernel-side API: context types and helpers, as plain Go stubs                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `compiler`       | loading (`compiler.go`), code generation (`gen.go`, `calls.go`), register allocation (`regalloc.go`), the userland file (`emit.go`)                                                                                                                                                                                                                                                                                                                                                                        |
| `bpf`            | kernel-side API: context types and helpers, as plain Go stubs                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `rt`             | userland runtime: `Map[K, V]`, `Chan[T]`, `Var[T]`, kernel field relocation, BTF from Go types                                                                                                                                                                                                                                                                                                                                                                                                             |
| `examples`       | `hello` (the smallest program: a tracepoint and `bpf.Printf`), `execsnoop` (tracepoint, kernel struct, variables), `xdpcount` (XDP), `syscount` (tp_btf, per-CPU map, direct kernel struct loads), `systime` (maps keyed by a task) `mmsgcount` (syscall exit tracepoints, a histogram in a per-CPU map), `tasks` (an iterator program), `tcplife` (sockops, an LRU map, a channel), `portrange` (sk_lookup and a map of sockets) and `xdpblock` (tail calls through an array of programs, a bloom filter) |
| `internal/tests` | programs used by the compiler tests                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
