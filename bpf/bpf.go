// Package bpf is the kernel-side API for programs compiled by go2bpf.
//
// Everything here is ordinary Go, so a file tagged //go:build bpf type-checks,
// works with gopls and can be unit-tested with "go test -tags bpf". The
// compiler recognises the functions in this package and replaces each call
// with the matching BPF helper; the Go bodies below are only what runs when
// the code is executed as a normal Go program.
package bpf

// XDP is the context of an XDP program (struct xdp_md).
type XDP struct {
	data, dataEnd, dataMeta uint32
	IngressIfindex          uint32
	RxQueueIndex            uint32
	EgressIfindex           uint32

	pkt []byte // only used when running as plain Go
}

// NewXDP builds a context around a packet, for running a program as plain Go.
func NewXDP(pkt []byte) *XDP { return &XDP{pkt: pkt} }

// Packet returns the packet bytes. Indexing the slice compiles to a bounds
// check against data_end; an out-of-range index ends the program with
// result 0 (XDP_ABORTED), where plain Go would panic.
func (x *XDP) Packet() []byte { return x.pkt }

// XDP verdicts.
const (
	XDPAborted = 0
	XDPDrop    = 1
	XDPPass    = 2
	XDPTx      = 3
)

// SyscallEnter is the context of a syscalls/sys_enter_* tracepoint.
type SyscallEnter struct {
	_    uint64
	ID   int64
	Args [6]uint64
}

// SyscallExit is the context of a syscalls/sys_exit_* tracepoint.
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
type Tracing struct {
	Args [12]uint64
}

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
