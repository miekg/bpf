package compiler

import (
	"go/types"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/tools/go/ssa"
)

// A function marked //bpf:global becomes a global function of the program.
// The kernel verifies an ordinary (static) function again for every call,
// with what it knows about the arguments of that call. A global function it
// verifies once, on its own, knowing only the types of the parameters; at a
// call it checks the arguments against those types and takes the result to
// be any number. For a large program that is the difference between fitting
// the verifier's limit of a million instructions and not.
//
// The price is in what can cross the call. The kernel has three kinds of
// parameter: a number, the program's context, and a pointer to memory of a
// fixed size. So a global function takes integers, the context, and
// pointers to (or values of) integers, arrays and structs without pointers
// in them; no slices, strings or pointers into the kernel. What a pointer
// points to is, after the call, unknown to the verifier, and so are the
// results: they have no pointers either.
//
// Nothing else changes. The function is called like any other, panics the
// same way, and returns its results the same way (see resultPtr): the
// hidden result pointer is a pointer to memory of a fixed size as well.
//
// The kernel lets a caller pass nil for a pointer to memory, so the
// function checks every one before anything else. A nil pointer is a panic,
// as it would be in Go when the function used it.

// ctxNames is what the kernel calls the context struct of a program type.
// A program type that is not listed has no such name: there the parameter
// is marked as the context with a tag (Linux 6.8).
var ctxNames = map[ebpf.ProgramType]string{
	ebpf.XDP:            "xdp_md",
	ebpf.SchedCLS:       "__sk_buff",
	ebpf.SocketFilter:   "__sk_buff",
	ebpf.SockOps:        "bpf_sock_ops",
	ebpf.SkMsg:          "sk_msg_md",
	ebpf.SkLookup:       "bpf_sk_lookup",
	ebpf.CGroupSKB:      "__sk_buff",
	ebpf.CGroupSockAddr: "bpf_sock_addr",
	ebpf.Kprobe:         "pt_regs",
	ebpf.PerfEvent:      "bpf_perf_event_data",
	ebpf.RawTracepoint:  "bpf_raw_tracepoint_args",
}

// isCtx reports whether a parameter of type t is the program's context.
func (c *compiler) isCtx(t types.Type) bool {
	return c.ctxType != nil && isPointer(t) && types.Identical(t, c.ctxType)
}

// nilChecked reports whether the global function fn has a pointer to memory
// among the words it is called with.
func (c *compiler) nilChecked(fn *ssa.Function) bool {
	g := &fgen{c: c, f: fn}
	if g.resultsViaPtr(fn.Signature) {
		return true
	}
	for _, p := range fn.Params {
		if isPointer(p.Type()) && !c.isCtx(p.Type()) || g.kindOf(p.Type()) == kAgg {
			return true
		}
	}
	return false
}

// globalParams checks that the kernel can describe the parameters and
// results of a global function, and compiles the nil checks. The words of
// the parameters are still in R1 and up.
func (g *fgen) globalParams(words int) {
	f := g.f
	if g.entry {
		g.c.errorf(f.Pos(), "%s is a program, which cannot be //bpf:global as well", f.Name())
		return
	}
	if f.Signature.TypeParams() != nil || f.Origin() != nil {
		g.c.errorf(f.Pos(), "//bpf:global %s: a generic function cannot be global", f.Name())
		return
	}
	if words > 5 {
		g.c.errorf(f.Pos(), "//bpf:global %s: a global function has at most five parameters (four when its results do not fit a register or it can panic); put them in a struct and pass a pointer to it", f.Name())
		return
	}
	var ptrs []asm.Register
	r := asm.R1
	if g.viaPtr {
		ptrs = append(ptrs, r)
		r++
	}
	for _, p := range f.Params {
		t := p.Type()
		switch k := g.kindOf(t); {
		case k == kSlice:
			g.c.errorf(p.Pos(), "//bpf:global %s: parameter %s is a %s, which the kernel cannot check a caller against; pass a pointer to an array", f.Name(), p.Name(), map[bool]string{true: "string", false: "slice"}[isString(t)])
			r += sliceWords
			continue
		case k == kAgg:
			if !g.c.plain(t) {
				g.c.errorf(p.Pos(), "//bpf:global %s: parameter %s must not have pointers in it", f.Name(), p.Name())
			}
			ptrs = append(ptrs, r)
		case g.c.isCtx(t):
		case isPointer(t):
			elem := t.Underlying().(*types.Pointer).Elem()
			if _, kernel := g.c.kernelStruct(elem); kernel {
				g.c.errorf(p.Pos(), "//bpf:global %s: parameter %s points into the kernel; a global function takes integers, the context, and pointers to the program's own memory", f.Name(), p.Name())
			} else if !g.c.plain(elem) {
				g.c.errorf(p.Pos(), "//bpf:global %s: parameter %s must point to integers, arrays or structs of them, not %s", f.Name(), p.Name(), elem)
			}
			ptrs = append(ptrs, r)
		}
		r++
	}
	for res := range f.Signature.Results().Variables() {
		if !g.c.plain(res.Type()) {
			g.c.errorf(f.Pos(), "//bpf:global %s: a result of a global function is an integer, an array or a struct of them, not %s", f.Name(), res.Type())
		}
	}
	for _, r := range ptrs {
		ok := g.e.newLabel(g.name)
		g.emit(asm.JNE.Imm(r, 0, ok))
		g.emit(asm.Mov.Imm(asm.R0, int32(g.panicStatus())))
		g.emit(asm.Return())
		g.e.label(ok)
	}
}
