package bpf

import (
	"fmt"
	"os"
	"reflect"
	"unsafe"
)

// The functions in this file are BPF helpers. The compiler replaces a call
// with the helper; run as plain Go they return zero.

// KtimeGetBootNs returns the time since boot in nanoseconds, including time
// spent suspended.
func KtimeGetBootNs() uint64 { return 0 }

// KtimeGetCoarseNs is a faster, less precise KtimeGetNs.
func KtimeGetCoarseNs() uint64 { return 0 }

// Jiffies64 returns the kernel's jiffies counter.
func Jiffies64() uint64 { return 0 }

// GetNumaNodeID returns the NUMA node the program runs on.
func GetNumaNodeID() uint32 { return 0 }

// GetCurrentCgroupID returns the id of the current task's cgroup (cgroup v2).
func GetCurrentCgroupID() uint64 { return 0 }

// GetCurrentAncestorCgroupID returns the id of the current task's ancestor
// cgroup at the given level; level 0 is the root.
func GetCurrentAncestorCgroupID(level int) uint64 { return 0 }

// SendSignal sends a signal to the current task. It returns 0 on success.
func SendSignal(sig uint32) int { return 0 }

// Redirect sends the packet out of the interface with the given index when
// the program returns the value Redirect returned (XDPRedirect for XDP).
func Redirect(ifindex uint32, flags uint64) int { return XDPRedirect }

// StackMap stores stack traces. Declare one at package level:
//
//	var stacks = bpf.NewStackMap(4096)
//
// and record the stack at some point with StackID. Userland looks the
// trace up by that id.
type StackMap struct{ _ [0]func() }

// NewStackMap returns a map for up to n distinct stack traces.
func NewStackMap(n int) StackMap { return StackMap{} }

// Flags for StackID.
const (
	UserStack = 1 << 8 // record the user-space stack instead of the kernel's
)

// StackID records the stack trace at the point where the program runs and
// returns its id in m, or a negative error. Equal traces get the same id,
// so the id works as a map key for counting. ctx is the program's context.
func StackID[C any](ctx *C, m *StackMap, flags uint64) int64 { return -1 }

// Printf writes a line of debug output to the kernel's trace pipe, which
// can be read with
//
//	cat /sys/kernel/tracing/trace_pipe
//
// or with rt.Trace. The format is a constant and follows fmt.Printf for the
// verbs that make sense here: %d, %x, %X, %c and %v for integers and bools,
// %s for a pointer to a byte array holding a NUL-terminated string, and %p
// for pointers. Widths and the flags 0, -, + and space work, as in %08x. At most three values can
// be printed per call. The println builtin works too.
//
// This is meant for debugging: the output is shared by the whole machine
// and the call is slow. Run as plain Go, Printf writes to standard error.
func Printf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format, cstrings(args)...)
}

// Sprintf writes text into the array of bytes dst points to, with a zero
// byte behind it, and returns how many bytes of text that is. Text that does
// not fit is cut off. The format is a constant and follows Printf; up to
// twelve values can be given.
//
//	var line [32]byte
//	n := bpf.Sprintf(&line, "%s:%d", &comm, pid)
//
// It needs Linux 5.13.
func Sprintf[T any](dst *T, format string, args ...any) int {
	b := unsafe.Slice((*byte)(unsafe.Pointer(dst)), unsafe.Sizeof(*dst))
	if len(b) == 0 {
		return 0
	}
	n := copy(b[:len(b)-1], fmt.Sprintf(format, cstrings(args)...))
	b[n] = 0
	return n
}

// cstrings returns args with every pointer to a byte array replaced by the
// string the array holds, which is how the kernel prints one with %s.
func cstrings(args []any) []any {
	args = append([]any(nil), args...)
	for i, a := range args {
		// A pointer to a byte array prints as the string it holds.
		v := reflect.ValueOf(a)
		if v.Kind() == reflect.Pointer && v.Elem().Kind() == reflect.Array && v.Elem().Type().Elem().Kind() == reflect.Uint8 {
			b := make([]byte, 0, v.Elem().Len())
			for j := 0; j < v.Elem().Len() && v.Elem().Index(j).Uint() != 0; j++ {
				b = append(b, byte(v.Elem().Index(j).Uint()))
			}
			args[i] = string(b)
		}
	}
	return args
}
