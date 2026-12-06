package compiler

import (
	"go/types"

	"github.com/cilium/ebpf/asm"
	"golang.org/x/tools/go/ssa"
)

// An intrinsic replaces a call to a known Go function with BPF code.
type intrinsic func(g *fgen, v *ssa.Call, args []ssa.Value)

// intrinsics maps Go functions to their BPF equivalent. Standard library
// functions are listed where BPF has something with the same meaning.
var intrinsics = map[string]intrinsic{
	BPFPkg + ".KtimeGetNs":         helper(asm.FnKtimeGetNs),
	BPFPkg + ".GetCurrentPidTgid":  helper(asm.FnGetCurrentPidTgid),
	BPFPkg + ".GetCurrentUidGid":   helper(asm.FnGetCurrentUidGid),
	BPFPkg + ".GetSmpProcessorID":  helper(asm.FnGetSmpProcessorId),
	BPFPkg + ".GetCurrentComm":     memHelper(asm.FnGetCurrentComm),
	BPFPkg + ".ProbeReadUser":      memHelper(asm.FnProbeReadUser),
	BPFPkg + ".ProbeReadUserStr":   memHelper(asm.FnProbeReadUserStr),
	BPFPkg + ".ProbeReadKernel":    memHelper(asm.FnProbeReadKernel),
	BPFPkg + ".ProbeReadKernelStr": memHelper(asm.FnProbeReadKernelStr),
	BPFPkg + ".CurrentTask":        currentTask,
	BPFPkg + ".KernelPointer":      identity,
	BPFPkg + ".Arg":                tracingArg,
	"(*" + BPFPkg + ".XDP).Packet": packet,

	"math/rand/v2.Uint32": helper(asm.FnGetPrandomU32),
	"math/rand.Uint32":    helper(asm.FnGetPrandomU32),

	"sync/atomic.AddUint64": atomicAdd(8),
	"sync/atomic.AddInt64":  atomicAdd(8),
	"sync/atomic.AddUint32": atomicAdd(4),
	"sync/atomic.AddInt32":  atomicAdd(4),

	"(encoding/binary.bigEndian).Uint16":    byteOrder(2, true),
	"(encoding/binary.bigEndian).Uint32":    byteOrder(4, true),
	"(encoding/binary.bigEndian).Uint64":    byteOrder(8, true),
	"(encoding/binary.littleEndian).Uint16": byteOrder(2, false),
	"(encoding/binary.littleEndian).Uint32": byteOrder(4, false),
	"(encoding/binary.littleEndian).Uint64": byteOrder(8, false),
}

func (g *fgen) result(v *ssa.Call) {
	if g.kindOf(v.Type()) == kScalar {
		g.norm(asm.R0, v.Type())
		g.set(v, asm.R0)
	}
}

// helper calls a BPF helper whose arguments are all scalars.
func helper(fn asm.BuiltinFunc) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		for i, a := range args {
			g.reg(a, asm.R1+asm.Register(i))
		}
		g.emit(fn.Call())
		g.result(v)
	}
}

// kernelElem checks that a call returns a pointer to a //bpf:kernel struct.
func (g *fgen) kernelElem(v *ssa.Call, fn string) bool {
	elem := v.Type().Underlying().(*types.Pointer).Elem()
	if _, ok := g.c.kernelStruct(elem); !ok {
		g.errorf("bpf.%s: %s must be a struct marked //bpf:kernel", fn, elem)
		return false
	}
	return true
}

// currentTask compiles bpf.CurrentTask[T](). In fentry, fexit and tp_btf
// programs the helper returns a pointer the verifier knows the type of, so
// its fields can be loaded directly.
func currentTask(g *fgen, v *ssa.Call, args []ssa.Value) {
	if !g.kernelElem(v, "CurrentTask") {
		return
	}
	fn := asm.FnGetCurrentTask
	if g.c.btfProg {
		fn = asm.FnGetCurrentTaskBtf
	}
	g.emit(fn.Call())
	g.set(v, asm.R0)
}

// tracingArg compiles bpf.Arg[T](ctx, i): argument i of the traced function
// or tracepoint, which the verifier types from the kernel's BTF.
func tracingArg(g *fgen, v *ssa.Call, args []ssa.Value) {
	if !g.kernelElem(v, "Arg") {
		return
	}
	if !g.c.btfProg {
		g.errorf("bpf.Arg needs a //bpf:fentry, //bpf:fexit or //bpf:tp_btf program")
		return
	}
	i, ok := args[1].(*ssa.Const)
	if !ok || g.constVal(i) < 0 || g.constVal(i) > 11 {
		g.errorf("the argument number of bpf.Arg must be a constant from 0 to 11")
		return
	}
	ctx := g.use(args[0], asm.R1)
	d := g.out(v, asm.R1)
	g.emit(asm.LoadMem(d, ctx, int16(8*g.constVal(i)), asm.DWord))
	g.set(v, d)
}

// identity compiles a conversion that only exists for Go's type system.
func identity(g *fgen, v *ssa.Call, args []ssa.Value) {
	g.set(v, g.use(args[0], asm.R1))
}

// memHelper calls a helper of the form fn(dst, sizeof(*dst) [, addr]).
func memHelper(fn asm.BuiltinFunc) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		elem := args[0].Type().Underlying().(*types.Pointer).Elem()
		if !g.c.plain(elem) {
			g.errorf("the destination must point to integers, arrays or structs of them, not %s", elem)
			return
		}
		g.reg(args[0], asm.R1)
		g.emit(asm.Mov.Imm(asm.R2, int32(g.memSize(elem))))
		if len(args) > 1 {
			g.reg(args[1], asm.R3)
		}
		g.emit(fn.Call())
		g.result(v)
	}
}

// packet compiles ctx.Packet(): the slice is the pair data, data_end.
func packet(g *fgen, v *ssa.Call, args []ssa.Value) {
	dst := g.loc(v)
	ctx := g.use(args[0], asm.R1)
	g.emit(asm.LoadMem(asm.R2, ctx, 0, asm.Word))
	g.emit(asm.LoadMem(asm.R3, ctx, 4, asm.Word))
	g.emit(asm.StoreMem(asm.R10, dst.off, asm.R2, asm.DWord))
	g.emit(asm.StoreMem(asm.R10, dst.off+8, asm.R3, asm.DWord))
}

// atomicAdd compiles atomic.AddUint64(&x, n) to an atomic add instruction.
func atomicAdd(size int64) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		if refs := v.Referrers(); refs != nil && len(*refs) > 0 {
			g.errorf("the result of atomic.Add is not available in BPF; read the value back instead")
			return
		}
		val := g.use(args[1], asm.R1)
		base, off := g.ea(g.addrOf(args[0]), size)
		ins := asm.StoreXAdd(base, val, asmSize(size))
		ins.Offset = off
		g.emit(ins)
	}
}

// byteOrder compiles binary.BigEndian.Uint16(pkt[n:]) and friends to a
// bounds-checked packet load. BPF targets are assumed little-endian.
func byteOrder(size int64, big bool) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		s := args[len(args)-1]
		if g.kindOf(s.Type()) != kSlice {
			g.errorf("encoding/binary only works on packet slices in BPF")
			return
		}
		base, off := g.ea(addr{kind: aPkt, base: s}, size)
		d := g.out(v, asm.R1)
		g.emit(asm.LoadMem(d, base, off, asmSize(size)))
		if big {
			g.emit(asm.HostTo(asm.BE, d, asmSize(size)))
		}
		g.set(v, d)
	}
}

// wholeTail reports whether the packet slice x runs to the end of the
// packet.
func (g *fgen) wholeTail(x ssa.Value) bool {
	switch x := x.(type) {
	case *ssa.Call:
		return true
	case *ssa.Slice:
		return x.High == nil && g.wholeTail(x.X)
	}
	return false
}

func funcName(f *ssa.Function) string {
	if recv := f.Signature.Recv(); recv != nil {
		t := recv.Type()
		if p, ok := t.(*types.Pointer); ok {
			t = p.Elem()
		}
		if n, ok := t.(*types.Named); ok {
			return n.Obj().Name() + "." + f.Name()
		}
	}
	return f.Name()
}

func (g *fgen) call(v *ssa.Call) {
	com := v.Common()
	if com.IsInvoke() {
		g.errorf("interface method calls are not supported in BPF")
		return
	}
	if b, ok := com.Value.(*ssa.Builtin); ok {
		switch b.Name() {
		case "delete":
			m := g.mapOf(com.Args[0])
			if m == nil {
				return
			}
			g.ptrTo(com.Args[1], asm.R2)
			g.mapPtr(m, asm.R1)
			g.emit(asm.FnMapDeleteElem.Call())
		case "len":
			// len(pkt) is data_end - data. A slice cut short with pkt[a:b]
			// still ends at data_end here, so its length is not known.
			x := com.Args[0]
			if g.kindOf(x.Type()) != kSlice || !g.wholeTail(x) {
				g.errorf("len is only supported on ctx.Packet() and on pkt[n:] slices of it in BPF")
				return
			}
			l := g.loc(x)
			d := g.out(v, asm.R0)
			g.emit(asm.LoadMem(d, asm.R10, l.off+8, asm.DWord))
			g.emit(asm.LoadMem(asm.R1, asm.R10, l.off, asm.DWord))
			g.emit(asm.Sub.Reg(d, asm.R1))
			g.set(v, d)
		default:
			g.errorf("builtin %s is not supported in BPF", b.Name())
		}
		return
	}
	callee := com.StaticCallee()
	if callee == nil {
		g.errorf("calls through function values are not supported in BPF")
		return
	}
	origin := callee
	if o := callee.Origin(); o != nil {
		origin = o
	}
	key := origin.RelString(nil)
	if in, ok := intrinsics[key]; ok {
		in(g, v, com.Args)
		return
	}
	if origin.Pkg != g.c.spkg || len(callee.Blocks) == 0 {
		g.errorf("%s is not available in BPF", key)
		return
	}

	// A call to another function of the package becomes a BPF-to-BPF call:
	// arguments in R1-R5, result in R0. The callee has its own R6-R9.
	var words []func(r asm.Register)
	for _, a := range com.Args {
		a := a
		switch g.kindOf(a.Type()) {
		case kScalar:
			if isAddr(a) {
				// Computing an address needs scratch registers that may
				// already hold arguments, so do it up front.
				l := g.temp(8)
				g.emit(asm.StoreMem(asm.R10, l.off, g.use(a, asm.R1), asm.DWord))
				words = append(words, func(r asm.Register) { g.emit(asm.LoadMem(r, asm.R10, l.off, asm.DWord)) })
				continue
			}
			words = append(words, func(r asm.Register) { g.reg(a, r) })
		case kSlice:
			for i := int16(0); i < 2; i++ {
				i := i
				words = append(words, func(r asm.Register) {
					if _, ok := a.(*ssa.Const); ok {
						g.emit(asm.Mov.Imm(r, 0))
						return
					}
					g.emit(asm.LoadMem(r, asm.R10, g.loc(a).off+8*i, asm.DWord))
				})
			}
		default:
			g.errorf("an argument of type %s cannot be passed to a function in BPF; pass a pointer instead", a.Type())
			return
		}
	}
	if len(words) > 5 {
		g.errorf("BPF functions take at most five machine words of arguments")
		return
	}
	for i, w := range words {
		w(asm.R1 + asm.Register(i))
	}
	g.emit(asm.Call.Label(funcName(callee)))
	switch g.kindOf(v.Type()) {
	case kScalar:
		g.set(v, asm.R0)
	case kNone:
	default:
		g.errorf("a function returning %s cannot be called in BPF; return a single integer, bool or pointer", v.Type())
	}
	g.callees = append(g.callees, callee)
}
