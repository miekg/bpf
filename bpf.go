// Package bpf is the kernel-side API for programs compiled by go2bpf.
//
// Everything here is ordinary Go, so a file tagged //go:build bpf type-checks,
// works with gopls and can be unit-tested with "go test -tags bpf". The
// compiler recognises the functions in this package and replaces each call
// with the matching BPF helper; the Go bodies below are only what runs when
// the code is executed as a normal Go program.
//
// # Directives
//
// A comment that starts with //bpf: says what the kernel is to make of the
// declaration under it. Above a function with a context it makes it a
// program, and says of what kind:
//
//	//bpf:xdp
//	func count(ctx *bpf.XDP) int { ... }
//
// The context decides which there are to choose from, and each context
// type lists its directives in its documentation: [XDP], [SKB], [SockAddr],
// [SockOps], [SkMsg], [SkLookup], [SyscallEnter], [SyscallExit],
// [RawTracepoint], [Tracing], [LSM], [Regs] and [PerfEvent].
//
// Above a package-level map, which is a hash map without one: //bpf:lru,
// //bpf:percpu, //bpf:array, //bpf:lpm and //bpf:bloom. Above a channel,
// which is a ring buffer without one: //bpf:queue and //bpf:stack. Above
// another function: //bpf:kfunc and //bpf:global. Above a struct type:
// //bpf:kernel. Anywhere: //bpf:license.
//
// The command go2bpf -directives prints all of them with what they mean
// and the name C has for each in SEC().
package bpf

import "syscall"

// XDP is the context of an XDP program (struct xdp_md), which sees every
// packet a network interface receives before the kernel's network stack
// does.
//
//	//bpf:xdp
//	func count(ctx *bpf.XDP) int
type XDP struct {
	data, dataEnd, dataMeta uint32
	IngressIfindex          uint32
	RxQueueIndex            uint32
	EgressIfindex           uint32

	// Only used when running as plain Go: the packet is buf[head:tail],
	// with room on both sides as the kernel provides.
	pkt        []byte
	buf        []byte
	head, tail int
}

const xdpRoom = 256 // headroom and tailroom of a test packet

// NewXDP builds a context around a copy of a packet, for running a program
// as plain Go.
func NewXDP(pkt []byte) *XDP {
	x := &XDP{buf: make([]byte, xdpRoom+len(pkt)+xdpRoom), head: xdpRoom, tail: xdpRoom + len(pkt)}
	copy(x.buf[x.head:], pkt)
	x.pkt = x.buf[x.head:x.tail:x.tail]
	return x
}

// AdjustHead moves the start of the packet by delta bytes: a negative delta
// makes room in front of it (to push a header), a positive one removes bytes
// (to pop one). It returns 0 on success. Slices obtained from Packet before
// the call are no longer valid; call Packet again.
func (x *XDP) AdjustHead(delta int) int {
	head := x.head + delta
	if head < 0 || head > x.tail-14 {
		return -1
	}
	x.head = head
	x.pkt = x.buf[x.head:x.tail:x.tail]
	return 0
}

// AdjustTail moves the end of the packet by delta bytes: negative to trim
// it, positive to grow it (new bytes are zero). It returns 0 on success.
// Slices obtained from Packet before the call are no longer valid.
func (x *XDP) AdjustTail(delta int) int {
	tail := x.tail + delta
	if tail > len(x.buf) || tail < x.head+14 {
		return -1
	}
	for i := x.tail; i < tail; i++ {
		x.buf[i] = 0
	}
	x.tail = tail
	x.pkt = x.buf[x.head:x.tail:x.tail]
	return 0
}

// Packet returns the packet bytes. Indexing the slice compiles to a bounds
// check against data_end; an out-of-range index ends the program with
// result 0 (XDP_ABORTED), where plain Go would panic.
func (x *XDP) Packet() Packet { return x.pkt }

// XDP verdicts.
const (
	XDPAborted  = 0
	XDPDrop     = 1
	XDPPass     = 2
	XDPTx       = 3
	XDPRedirect = 4
)

// SyscallEnter is the context of a syscalls/sys_enter_* tracepoint. Other
// tracepoints have a context of their own: a struct with the fields of the
// tracepoint's format.
//
//	//bpf:tracepoint syscalls/sys_enter_execve
//	func execve(ctx *bpf.SyscallEnter) int
type SyscallEnter struct {
	_    uint64
	ID   int64
	Args [6]uint64
}

// SyscallExit is the context of a syscalls/sys_exit_* tracepoint.
//
//	//bpf:tracepoint syscalls/sys_exit_openat
//	func opened(ctx *bpf.SyscallExit) int
type SyscallExit struct {
	_   uint64
	ID  int64
	Ret int64
}

// KtimeGetNs returns the time since boot in nanoseconds.
func KtimeGetNs() uint64 { return 0 }

// GetCurrentPidTgid returns tgid<<32 | pid of the current task.
func GetCurrentPidTgid() uint64 { return 0 }

// GetCurrentUidGid returns gid<<32 | uid of the current task.
func GetCurrentUidGid() uint64 { return 0 }

// GetSmpProcessorID returns the number of the CPU the program runs on.
func GetSmpProcessorID() uint32 { return 0 }

// GetCurrentComm copies the current task's command name into dst, which is
// normally a *[16]byte.
func GetCurrentComm[T any](dst *T) int { return 0 }

// CString returns b up to its first zero byte, or all of b if it has none:
// the text of a name the kernel keeps in a fixed-size array, such as a
// command name. In BPF the result is b's memory, as with string(b), not a
// copy.
func CString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// ProbeReadUser fills dst from user-space memory at addr.
func ProbeReadUser[T any](dst *T, addr uint64) int { return 0 }

// ProbeReadUserStr copies a NUL-terminated string from user space into dst,
// normally a pointer to a byte array. It returns the length including the
// NUL, or a negative error.
func ProbeReadUserStr[T any](dst *T, addr uint64) int { return 0 }

// ProbeReadKernel fills dst from kernel memory at addr.
func ProbeReadKernel[T any](dst *T, addr uint64) int { return 0 }

// RawTracepoint is the context of a raw tracepoint: the tracepoint's
// arguments, as the kernel passes them.
//
//	//bpf:raw_tracepoint sched_process_exec
//	func exec(ctx *bpf.RawTracepoint) int
type RawTracepoint struct {
	Args [8]uint64
}

// ProbeReadKernelStr copies a NUL-terminated string from kernel memory into
// dst, normally a pointer to a byte array.
func ProbeReadKernelStr[T any](dst *T, addr uint64) int { return 0 }

// CurrentTask returns the kernel's task_struct of the current task, seen
// through T, which must be a struct marked //bpf:kernel task_struct:
//
//	//bpf:kernel task_struct
//	type Task struct {
//		Pid        int32
//		Tgid       int32
//		RealParent *Task
//	}
//
//	parent := bpf.CurrentTask[Task]().RealParent.Tgid
//
// The struct lists only the fields the program needs. A field is matched to
// the kernel's by name (snake_case of the Go name, or a `bpf:"name"` tag) and
// its offset is taken from the running kernel when the program is loaded.
// Reads go through bpf_probe_read_kernel, so a bad pointer reads as zero.
//
// As plain Go this returns nil.
func CurrentTask[T any]() *T { return nil }

// KernelPointer treats addr as a pointer to the kernel struct T, which must
// be marked //bpf:kernel. Use it for addresses taken from registers or
// tracepoint arguments.
func KernelPointer[T any](addr uint64) *T { return nil }

// Tracing is the context of an fentry, fexit or tp_btf program: the
// arguments of the traced kernel function or tracepoint. An fexit program
// finds the function's result after its arguments.
//
// The kernel knows the type of every argument, and so does the verifier.
// Integer arguments are read as ctx.Args[i]; pointers to kernel structs are
// taken with Arg.
//
//	//bpf:fentry do_sys_openat2      the start of a kernel function
//	//bpf:fexit do_sys_openat2       its return
//	//bpf:tp_btf sched_switch        a tracepoint
//	//bpf:iter task                  every task, file, ... the kernel has
//	func open(ctx *bpf.Tracing) int
//
// All but tp_btf may sleep with .s behind the name: //bpf:fentry.s.
type Tracing struct {
	Args [12]uint64
}

// LSM is the context of a //bpf:lsm program: the arguments of the security
// hook, read like those of a traced function. The result is the hook's: 0
// to allow, a negative errno to deny.
//
//	//bpf:lsm file_open
//	func open(ctx *bpf.LSM) int
type LSM = Tracing

// What a //bpf:lsm program returns to refuse the operation; 0 allows it. Any
// other negative errno value will do as well.
const (
	EPERM  = -1 * int(syscall.EPERM)  // operation not permitted
	EACCES = -1 * int(syscall.EACCES) // permission denied
)

// Arg returns argument i of the traced function or tracepoint as a pointer
// to the kernel struct T, which must be marked //bpf:kernel:
//
//	//bpf:kernel open_how
//	type OpenHow struct{ Flags, Mode uint64 }
//
//	//bpf:fentry do_sys_openat2
//	func open(ctx *bpf.Tracing) int {
//		how := bpf.Arg[OpenHow](ctx, 2)
//		flags := how.Flags
//
// Because the verifier knows what such a pointer points to, reading a field
// through it is a single load instruction rather than a call to
// bpf_probe_read_kernel, and so is following a pointer field. The same holds
// for CurrentTask in these program types.
//
// As plain Go this returns nil.
func Arg[T any](ctx *Tracing, i int) *T { return nil }
