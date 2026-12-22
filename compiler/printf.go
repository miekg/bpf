package compiler

import (
	"fmt"
	"go/constant"
	"go/types"
	"strings"

	"github.com/cilium/ebpf/asm"
	"golang.org/x/tools/go/ssa"
)

// Debug output
//
// bpf.Printf and the println builtin compile to bpf_trace_printk, whose
// output appears in the kernel's trace pipe. The format string is a Go
// constant: it is translated to the kernel's printf dialect at compile time
// and stored, NUL-terminated, in the data map.

// stringData returns the offset in the data map of the NUL-terminated
// string s.
func (c *compiler) stringData(s string) int64 {
	if off, ok := c.strings[s]; ok {
		return off
	}
	off := int64(len(c.data))
	c.data = append(append(c.data, s...), 0)
	c.strings[s] = off
	return off
}

// constString returns the offset in the read-only data map of the
// NUL-terminated string s.
func (c *compiler) constString(s string) int64 {
	if off, ok := c.consts[s]; ok {
		return off
	}
	off := int64(len(c.rodata))
	c.rodata = append(append(c.rodata, s...), 0)
	c.consts[s] = off
	return off
}

// isPrintf reports whether call is to a function that takes a format and
// values, and which argument the values are.
func isPrintf(call *ssa.Call) (values int, ok bool) {
	callee := call.Common().StaticCallee()
	if callee == nil {
		return 0, false
	}
	if o := callee.Origin(); o != nil {
		callee = o // Sprintf is generic
	}
	switch callee.RelString(nil) {
	case BPFPkg + ".Printf":
		return 1, true
	case BPFPkg + ".SeqPrintf", BPFPkg + ".Sprintf":
		return 2, true
	}
	return 0, false
}

// findPrintfs looks for calls to bpf.Printf and takes apart the []any that
// Go builds for their arguments:
//
//	t0 = new [2]any
//	*(&t0[0]) = make any <- int32 (a)
//	*(&t0[1]) = make any <- uint64 (b)
//	bpf.Printf("...", t0[:]...)
//
// None of that is compiled; the call gets a and b directly.
func (g *fgen) findPrintfs() {
	for _, b := range g.f.Blocks {
		for _, ins := range b.Instrs {
			call, ok := ins.(*ssa.Call)
			if !ok {
				continue
			}
			at, ok := isPrintf(call)
			if !ok {
				continue
			}
			var args []ssa.Value
			sl, ok := call.Common().Args[at].(*ssa.Slice)
			if !ok {
				if _, isNil := call.Common().Args[at].(*ssa.Const); !isNil {
					g.c.errorf(call.Pos(), "bpf.Printf: pass the values directly, not a slice")
				}
				g.printfArgs[call] = nil
				continue
			}
			alloc, ok := sl.X.(*ssa.Alloc)
			if !ok {
				g.c.errorf(call.Pos(), "bpf.Printf: pass the values directly, not a slice")
				continue
			}
			arr := alloc.Type().Underlying().(*types.Pointer).Elem().Underlying().(*types.Array)
			args = make([]ssa.Value, arr.Len())
			g.skip[alloc], g.skip[sl] = true, true
			for _, ref := range *alloc.Referrers() {
				ia, ok := ref.(*ssa.IndexAddr)
				if !ok {
					continue
				}
				idx, _ := ia.Index.(*ssa.Const)
				for _, r2 := range *ia.Referrers() {
					st, ok := r2.(*ssa.Store)
					if !ok || idx == nil {
						continue
					}
					g.skip[st] = true
					if mi, ok := st.Val.(*ssa.MakeInterface); ok {
						g.skip[mi] = true
						g.fwd[mi] = call
						args[idx.Int64()] = mi.X
					}
				}
			}
			for i, a := range args {
				if a == nil {
					g.c.errorf(call.Pos(), "bpf.Printf: cannot tell what argument %d is", i+1)
				}
			}
			g.printfArgs[call] = args
		}
	}
}

// byteArrayPtr reports whether t is a pointer to an array of bytes, which
// %s prints as a NUL-terminated string.
func byteArrayPtr(t types.Type) bool {
	p, ok := t.Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	arr, ok := p.Elem().Underlying().(*types.Array)
	if !ok {
		return false
	}
	b, ok := arr.Elem().Underlying().(*types.Basic)
	return ok && b.Kind() == types.Uint8
}

// kernelVerb returns the kernel printf conversion for a Go verb applied to
// a value of type t. Every value is passed as 64 bits.
func (g *fgen) kernelVerb(verb byte, t types.Type) (string, bool) {
	_, signed := g.intInfo(t)
	integer := g.kindOf(t) == kScalar && !isPointer(t)
	switch verb {
	case 'd':
		if integer && signed {
			return "lld", true
		}
		return "llu", integer
	case 'x':
		return "llx", g.kindOf(t) == kScalar
	case 'X':
		return "llX", integer
	case 'c':
		return "c", integer
	case 's':
		return "s", byteArrayPtr(t)
	case 'p':
		return "llx", isPointer(t)
	case 'v':
		switch {
		case byteArrayPtr(t):
			return "s", true
		case isPointer(t):
			return "llx", true
		case integer && signed:
			return "lld", true
		}
		return "llu", integer
	}
	return "", false
}

// printf compiles bpf.Printf(format, values...).
func printf(g *fgen, v *ssa.Call, args []ssa.Value) {
	format, ok := args[0].(*ssa.Const)
	if !ok || format.Value == nil || format.Value.Kind() != constant.String {
		g.errorf("the format of bpf.Printf must be a constant string")
		return
	}
	if out, ok := g.kernelFormat("bpf.Printf", constant.StringVal(format.Value), g.printfArgs[v]); ok {
		g.tracePrintk(out, g.printfArgs[v])
	}
}

// kernelFormat translates the Go format src for vals to the kernel's printf
// dialect: %d on an int32 and on a uint64 are different conversions there.
// fn is the function to name in errors.
func (g *fgen) kernelFormat(fn, src string, vals []ssa.Value) (string, bool) {
	var out strings.Builder
	next := 0
	for i := 0; i < len(src); i++ {
		if src[i] != '%' {
			out.WriteByte(src[i])
			continue
		}
		j := i + 1
		for j < len(src) && strings.IndexByte("0123456789-+ ", src[j]) >= 0 {
			j++
		}
		if j < len(src) && src[j] == '#' {
			g.errorf("%s: the # flag is not supported by the kernel; write the 0x yourself", fn)
			return "", false
		}
		if j >= len(src) {
			g.errorf("%s: the format ends in the middle of a verb", fn)
			return "", false
		}
		if src[j] == '%' {
			out.WriteString("%%")
			i = j
			continue
		}
		if next >= len(vals) {
			g.errorf("%s: the format has more verbs than there are values", fn)
			return "", false
		}
		if vals[next] == nil {
			return "", false
		}
		kv, ok := g.kernelVerb(src[j], vals[next].Type())
		if !ok {
			g.errorf("%s: %%%c does not work with a value of type %s (verbs: %%d %%x %%X %%c %%v for integers, %%s for a pointer to a byte array, %%p for pointers)", fn, src[j], vals[next].Type())
			return "", false
		}
		out.WriteString(src[i:j])
		out.WriteString(kv)
		next++
		i = j
	}
	if next != len(vals) {
		g.errorf("%s: %d values but %d verbs in the format", fn, len(vals), next)
		return "", false
	}
	return out.String(), true
}

// println compiles the print and println builtins: constant strings become
// part of the format, everything else is printed as a number.
func (g *fgen) println(args []ssa.Value, newline bool) {
	var format strings.Builder
	var vals []ssa.Value
	for i, a := range args {
		if i > 0 && newline {
			format.WriteByte(' ')
		}
		if c, ok := a.(*ssa.Const); ok && c.Value != nil {
			switch c.Value.Kind() {
			case constant.String:
				format.WriteString(strings.ReplaceAll(constant.StringVal(c.Value), "%", "%%"))
				continue
			case constant.Bool:
				fmt.Fprint(&format, constant.BoolVal(c.Value))
				continue
			case constant.Int:
				format.WriteString(c.Value.ExactString())
				continue
			}
		}
		kv, ok := g.kernelVerb('v', a.Type())
		if !ok || kv == "s" {
			g.errorf("println: %s", why(a.Type()))
			return
		}
		format.WriteString("%")
		format.WriteString(kv)
		vals = append(vals, a)
	}
	if newline {
		format.WriteByte('\n')
	}
	g.tracePrintk(format.String(), vals)
}

// tracePrintk emits bpf_trace_printk(format, len, values...).
func (g *fgen) tracePrintk(format string, vals []ssa.Value) {
	if len(vals) > 3 {
		g.errorf("at most three values can be printed at once in BPF; split the output over several calls")
		return
	}
	// Addresses need scratch registers to compute, so do those first.
	load := make([]func(r asm.Register), len(vals))
	for i, a := range vals {
		if g.kindOf(a.Type()) != kScalar {
			g.errorf("%s", why(a.Type()))
			return
		}
		if isAddr(a) {
			l := g.temp(8)
			g.emit(asm.StoreMem(asm.R10, l.off, g.use(a, asm.R1), asm.DWord))
			load[i] = func(r asm.Register) { g.emit(asm.LoadMem(r, asm.R10, l.off, asm.DWord)) }
			continue
		}
		load[i] = func(r asm.Register) { g.reg(a, r) }
	}
	for i, l := range load {
		l(asm.R3 + asm.Register(i))
	}
	off := g.c.stringData(format)
	g.emit(asm.LoadMapValue(asm.R1, 0, uint32(off)).WithReference(DataMap))
	g.emit(asm.Mov.Imm(asm.R2, int32(len(format)+1)))
	g.emit(asm.FnTracePrintk.Call())
}
