package compiler

import (
	"go/types"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/tools/go/ssa"

	"github.com/miekg/bpf/rt"
)

// An intrinsic replaces a call to a known Go function with BPF code.
type intrinsic func(g *fgen, v *ssa.Call, args []ssa.Value)

// intrinsics maps Go functions to their BPF equivalent. Standard library
// functions are listed where BPF has something with the same meaning.
var intrinsics = map[string]intrinsic{
	BPFPkg + ".KtimeGetNs":                   helper(asm.FnKtimeGetNs),
	BPFPkg + ".GetCurrentPidTgid":            helper(asm.FnGetCurrentPidTgid),
	BPFPkg + ".GetCurrentUidGid":             helper(asm.FnGetCurrentUidGid),
	BPFPkg + ".GetSmpProcessorID":            helper(asm.FnGetSmpProcessorId),
	BPFPkg + ".GetCurrentComm":               memHelper(asm.FnGetCurrentComm),
	BPFPkg + ".ProbeReadUser":                memHelper(asm.FnProbeReadUser),
	BPFPkg + ".ProbeReadUserStr":             memHelper(asm.FnProbeReadUserStr),
	BPFPkg + ".ProbeReadKernel":              memHelper(asm.FnProbeReadKernel),
	BPFPkg + ".ProbeReadKernelStr":           memHelper(asm.FnProbeReadKernelStr),
	BPFPkg + ".CopyFromUser":                 sleeping(memHelper(asm.FnCopyFromUser)),
	BPFPkg + ".SkbLoad":                      skbLoad,
	BPFPkg + ".SeqWrite":                     seqWrite,
	BPFPkg + ".SeqPrintf":                    seqPrintf,
	BPFPkg + ".Sprintf":                      sprintfBuf,
	BPFPkg + ".SeqNum":                       seqNum,
	"(*" + BPFPkg + ".SockOps).SetCallbacks": sockOpsFlags,
	BPFPkg + ".CurrentTask":                  currentTask,
	BPFPkg + ".KernelPointer":                identity,
	BPFPkg + ".Arg":                          tracingArg,
	"(*" + BPFPkg + ".XDP).Packet":           packet(0, 4),
	"(*" + BPFPkg + ".SKB).Packet":           packet(76, 80),
	"(*" + BPFPkg + ".SkMsg).Data":           packetPtrs(0, 8, asm.DWord),
	"(*" + BPFPkg + ".SockOps).Sock":         theSock,
	BPFPkg + ".MsgRedirect":                  msgRedirect,
	BPFPkg + ".SkAssign":                     skAssign,

	BPFPkg + ".KtimeGetBootNs":             helper(asm.FnKtimeGetBootNs),
	BPFPkg + ".KtimeGetCoarseNs":           helper(asm.FnKtimeGetCoarseNs),
	BPFPkg + ".Jiffies64":                  helper(asm.FnJiffies64),
	BPFPkg + ".GetNumaNodeID":              helper(asm.FnGetNumaNodeId),
	BPFPkg + ".GetCurrentCgroupID":         helper(asm.FnGetCurrentCgroupId),
	BPFPkg + ".GetCurrentAncestorCgroupID": helper(asm.FnGetCurrentAncestorCgroupId),
	BPFPkg + ".SendSignal":                 helper(asm.FnSendSignal),
	BPFPkg + ".Redirect":                   helper(asm.FnRedirect),
	BPFPkg + ".StackID":                    stackID,
	BPFPkg + ".Printf":                     printf,
	"(*" + BPFPkg + ".XDP).AdjustHead":     resizePacket(asm.FnXdpAdjustHead),
	"(*" + BPFPkg + ".XDP).AdjustTail":     resizePacket(asm.FnXdpAdjustTail),

	"math/rand/v2.Uint32": helper(asm.FnGetPrandomU32),
	"math/rand.Uint32":    helper(asm.FnGetPrandomU32),

	"math/bits.ReverseBytes16": byteSwap(2),
	"math/bits.ReverseBytes32": byteSwap(4),
	"math/bits.ReverseBytes64": byteSwap(8),

	"(encoding/binary.bigEndian).Uint16":    byteOrder(2, true),
	"(encoding/binary.bigEndian).Uint32":    byteOrder(4, true),
	"(encoding/binary.bigEndian).Uint64":    byteOrder(8, true),
	"(encoding/binary.littleEndian).Uint16": byteOrder(2, false),
	"(encoding/binary.littleEndian).Uint32": byteOrder(4, false),
	"(encoding/binary.littleEndian).Uint64": byteOrder(8, false),

	"(encoding/binary.bigEndian).PutUint16":    putByteOrder(2, true),
	"(encoding/binary.bigEndian).PutUint32":    putByteOrder(4, true),
	"(encoding/binary.bigEndian).PutUint64":    putByteOrder(8, true),
	"(encoding/binary.littleEndian).PutUint16": putByteOrder(2, false),
	"(encoding/binary.littleEndian).PutUint32": putByteOrder(4, false),
	"(encoding/binary.littleEndian).PutUint64": putByteOrder(8, false),

	// The order of the machine: no swapping at all.
	"(encoding/binary.nativeEndian).Uint16":    byteOrder(2, false),
	"(encoding/binary.nativeEndian).Uint32":    byteOrder(4, false),
	"(encoding/binary.nativeEndian).Uint64":    byteOrder(8, false),
	"(encoding/binary.nativeEndian).PutUint16": putByteOrder(2, false),
	"(encoding/binary.nativeEndian).PutUint32": putByteOrder(4, false),
	"(encoding/binary.nativeEndian).PutUint64": putByteOrder(8, false),

	"(time.Duration).Nanoseconds":  durationIn(1),
	"(time.Duration).Microseconds": durationIn(1e3),
	"(time.Duration).Milliseconds": durationIn(1e6),
}

// durationIn compiles d.Milliseconds() and the like: a duration, which is a
// number of nanoseconds, as a whole number of a larger unit. The division is
// signed and rounds towards zero; see the division in binop for why it is
// done on the magnitude.
func durationIn(unit int32) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		g.reg(args[0], asm.R0)
		if unit > 1 {
			pos, done := g.e.newLabel(g.name), g.e.newLabel(g.name)
			g.emit(asm.JSGE.Imm(asm.R0, 0, pos))
			g.emit(asm.Neg.Imm(asm.R0, 0))
			g.emit(asm.Div.Imm(asm.R0, unit))
			g.emit(asm.Neg.Imm(asm.R0, 0))
			g.emit(asm.Ja.Label(done))
			g.e.label(pos)
			g.emit(asm.Div.Imm(asm.R0, unit))
			g.e.label(done)
		}
		g.set(v, asm.R0)
	}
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
		g.errorf("bpf.Arg needs a //bpf:fentry, //bpf:fexit, //bpf:tp_btf or //bpf:lsm program")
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

// resizePacket calls a helper that moves the start or end of the packet. The
// kernel forgets everything it knew about the packet at that point, and so
// must the compiler: bounds checks made earlier no longer count.
func resizePacket(fn asm.BuiltinFunc) intrinsic {
	h := helper(fn)
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		h(g, v, args)
		clear(g.pktChecked)
	}
}

// stackID compiles bpf.StackID(ctx, &stacks, flags) to bpf_get_stackid.
func stackID(g *fgen, v *ssa.Call, args []ssa.Value) {
	var m *Map
	if gl, ok := args[1].(*ssa.Global); ok {
		if obj, ok := gl.Object().(*types.Var); ok {
			m = g.c.maps[obj]
		}
	}
	if m == nil || m.Type != ebpf.StackTrace {
		g.errorf("the second argument of bpf.StackID is the address of a package-level bpf.StackMap variable")
		return
	}
	g.reg(args[0], asm.R1)
	g.mapPtr(m, asm.R2)
	g.reg(args[2], asm.R3)
	g.emit(asm.FnGetStackid.Call())
	g.result(v)
}

// kfuncCall compiles a call to a function declared with //bpf:kfunc: a
// function of the kernel itself. The call instruction names it by the number
// of its type information in the running kernel, which is filled in when the
// program is loaded (rt.Relocate). The verifier checks the arguments against
// the kernel's own declaration of the function.
func (g *fgen) kfuncCall(v *ssa.Call, name string, args []ssa.Value) {
	if len(args) > 5 {
		g.errorf("kernel function %s: at most five arguments can be passed", name)
		return
	}
	var words []func(r asm.Register)
	for _, a := range args {
		if g.kindOf(a.Type()) != kScalar {
			g.errorf("kernel function %s: arguments are integers and pointers, not %s", name, a.Type())
			return
		}
		if isAddr(a) {
			// Computing an address needs scratch registers that may
			// already hold arguments, so do it up front.
			l := g.temp(8)
			g.emit(asm.StoreMem(asm.R10, l.off, g.use(a, asm.R1), asm.DWord))
			words = append(words, func(r asm.Register) { g.emit(asm.LoadMem(r, asm.R10, l.off, asm.DWord)) })
			continue
		}
		words = append(words, func(r asm.Register) { g.reg(a, r) })
	}
	for i, w := range words {
		w(asm.R1 + asm.Register(i))
	}
	g.e.relos = append(g.e.relos, rt.Relo{Insn: len(g.e.insns), Kfunc: name})
	g.emit(asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call), Src: asm.PseudoKfuncCall})
	switch k := g.kindOf(v.Type()); {
	case k == kNone:
	case k == kScalar && isPointer(v.Type()):
		g.set(v, asm.R0)
	case k == kScalar:
		g.result(v)
	default:
		g.errorf("kernel function %s: the result is an integer or a pointer, not %s", name, v.Type())
	}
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
//
// data and dataEnd are the offsets of those fields in the context.
func packet(data, dataEnd int16) intrinsic { return packetPtrs(data, dataEnd, asm.Word) }

// packetPtrs is packet for a context that holds the two pointers in fields
// of the given size.
func packetPtrs(data, dataEnd int16, size asm.Size) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		if g.c.progType == ebpf.SocketFilter {
			g.errorf("a socket filter cannot reach into the packet; copy what it needs out with bpf.SkbLoad(ctx, offset, &dst)")
			return
		}
		dst := g.loc(v)
		ctx := g.use(args[0], asm.R1)
		g.emit(asm.LoadMem(asm.R2, ctx, data, size))
		g.emit(asm.LoadMem(asm.R3, ctx, dataEnd, size))
		g.emit(asm.StoreMem(asm.R10, dst.off, asm.R2, asm.DWord))
		g.emit(asm.StoreMem(asm.R10, dst.off+8, asm.R3, asm.DWord))
		g.emit(asm.Sub.Reg(asm.R3, asm.R2))
		g.emit(asm.StoreMem(asm.R10, dst.off+16, asm.R3, asm.DWord))
	}
}

// isPacketCall reports whether fn is the Packet method of a context.
func isPacketCall(fn *ssa.Function) bool {
	if fn == nil {
		return false
	}
	switch fn.RelString(nil) {
	case "(*" + BPFPkg + ".XDP).Packet", "(*" + BPFPkg + ".SKB).Packet", "(*" + BPFPkg + ".SkMsg).Data":
		return true
	}
	return false
}

// The functions and types of sync/atomic, for 32 and 64 bit integers.
func init() {
	for name, size := range map[string]int64{"Uint64": 8, "Int64": 8, "Uintptr": 8, "Uint32": 4, "Int32": 4} {
		ops := map[string]intrinsic{
			"Add":            atomicAdd(size),
			"Load":           atomicLoad(size),
			"Store":          atomicStore(size),
			"Swap":           atomicSwap(size),
			"CompareAndSwap": atomicCAS(size),
			"And":            atomicBits(asm.AndAtomic, asm.FetchAnd, size),
			"Or":             atomicBits(asm.OrAtomic, asm.FetchOr, size),
		}
		for op, in := range ops {
			intrinsics["sync/atomic."+op+name] = in        // atomic.AddUint64(&x, n)
			intrinsics["(*sync/atomic."+name+")."+op] = in // x.Add(n) on an atomic.Uint64
		}
	}
}

// atomicIns builds an atomic instruction.
//
// cilium/ebpf (up to v0.22 at least) loses the operation when it encodes
// such an instruction: Marshal copies the immediate before it fills in the
// operation code, so every atomic operation is written out as a plain
// atomic add. Setting the immediate here as well gives the right encoding,
// and stays right once that is fixed.
func atomicIns(op asm.AtomicOp, dst, src asm.Register, size asm.Size, off int16) asm.Instruction {
	ins := op.Mem(dst, src, size, off)
	ins.Constant = int64(op >> 8)
	return ins
}

// used reports whether the result of a call is read.
func used(v *ssa.Call) bool {
	refs := v.Referrers()
	return refs != nil && len(*refs) > 0
}

// atomicAdd compiles atomic.AddUint64(&x, n) to an atomic add instruction.
// When the new value is wanted, the instruction that also fetches the old
// one is used (Linux 5.12).
func atomicAdd(size int64) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		if !used(v) {
			val := g.use(args[1], asm.R1)
			base, off := g.ea(g.addrOf(args[0]), size)
			g.emit(atomicIns(asm.AddAtomic, base, val, asmSize(size), off))
			return
		}
		g.reg(args[1], asm.R2)
		g.emit(asm.Mov.Reg(asm.R1, asm.R2))
		base, off := g.ea(g.addrOf(args[0]), size)
		g.emit(atomicIns(asm.FetchAdd, base, asm.R1, asmSize(size), off)) // R1 = old value
		g.emit(asm.Add.Reg(asm.R1, asm.R2))
		g.norm(asm.R1, v.Type())
		g.set(v, asm.R1)
	}
}

// atomicBits compiles atomic.AndUint32(&x, mask) and atomic.OrUint32(&x,
// mask) to the atomic and/or instructions (Linux 5.12). Unlike Add they
// give the value that was there before, which the fetching form of the
// instruction leaves in the source register.
func atomicBits(op, fetch asm.AtomicOp, size int64) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		if !used(v) {
			val := g.use(args[1], asm.R1)
			base, off := g.ea(g.addrOf(args[0]), size)
			g.emit(atomicIns(op, base, val, asmSize(size), off))
			return
		}
		g.reg(args[1], asm.R1)
		base, off := g.ea(g.addrOf(args[0]), size)
		g.emit(atomicIns(fetch, base, asm.R1, asmSize(size), off)) // R1 = old value
		g.norm(asm.R1, v.Type())
		g.set(v, asm.R1)
	}
}

// atomicLoad and atomicStore are plain loads and stores: a load or store of
// an aligned word is atomic.
func atomicLoad(size int64) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		base, off := g.ea(g.addrOf(args[0]), size)
		d := g.out(v, asm.R1)
		g.emit(asm.LoadMem(d, base, off, asmSize(size)))
		g.norm(d, v.Type())
		g.set(v, d)
	}
}

func atomicStore(size int64) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		val := g.use(args[1], asm.R1)
		base, off := g.ea(g.addrOf(args[0]), size)
		g.emit(asm.StoreMem(base, off, val, asmSize(size)))
	}
}

// atomicSwap compiles atomic.SwapUint64(&x, new) to the exchange
// instruction (Linux 5.12).
func atomicSwap(size int64) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		g.reg(args[1], asm.R1)
		base, off := g.ea(g.addrOf(args[0]), size)
		g.emit(atomicIns(asm.Xchg, base, asm.R1, asmSize(size), off)) // R1 = old value
		if used(v) {
			g.norm(asm.R1, v.Type())
			g.set(v, asm.R1)
		}
	}
}

// atomicCAS compiles atomic.CompareAndSwapUint64(&x, old, new) to the
// compare-and-exchange instruction (Linux 5.12), which compares with R0
// and leaves the value it found there.
func atomicCAS(size int64) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		g.reg(args[1], asm.R2) // old
		g.reg(args[2], asm.R1) // new
		base, off := g.ea(g.addrOf(args[0]), size)
		if base == asm.R0 {
			g.emit(asm.Mov.Reg(asm.R3, asm.R0))
			base = asm.R3
		}
		g.emit(asm.Mov.Reg(asm.R0, asm.R2))
		g.emit(atomicIns(asm.CmpXchg, base, asm.R1, asmSize(size), off))
		if !used(v) {
			return
		}
		// Swapped if what was found equals old. For 32 bit values the
		// instruction zero-extends R0, so compare the low words.
		done := g.e.newLabel(g.name)
		if size == 4 {
			g.emit(asm.Mov.Reg32(asm.R2, asm.R2))
			g.emit(asm.Mov.Reg32(asm.R0, asm.R0))
		}
		g.emit(asm.Mov.Imm(asm.R4, 1))
		g.emit(asm.JEq.Reg(asm.R0, asm.R2, done))
		g.emit(asm.Mov.Imm(asm.R4, 0))
		g.e.label(done)
		g.set(v, asm.R4)
	}
}

// byteOrder compiles binary.BigEndian.Uint16(pkt[n:]) and friends to a
// bounds-checked packet load. BPF targets are assumed little-endian.
func byteOrder(size int64, big bool) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		s := args[len(args)-1]
		if g.kindOf(s.Type()) != kSlice {
			g.errorf("encoding/binary works on slices of bytes in BPF")
			return
		}
		base, off := g.ea(g.sliceAddr(s), size)
		d := g.out(v, asm.R1)
		if g.whole(s, base, off, size) {
			g.emit(asm.LoadMem(d, base, off, asmSize(size)))
		} else {
			// Byte by byte, the first one lowest. d may be the register
			// the address is in.
			g.emit(asm.LoadMem(asm.R3, base, off, asm.Byte))
			for i := int64(1); i < size; i++ {
				g.emit(asm.LoadMem(asm.R2, base, off+int16(i), asm.Byte))
				g.emit(asm.LSh.Imm(asm.R2, int32(8*i)))
				g.emit(asm.Or.Reg(asm.R3, asm.R2))
			}
			g.emit(asm.Mov.Reg(d, asm.R3))
		}
		if big {
			g.emit(asm.HostTo(asm.BE, d, asmSize(size)))
		}
		g.set(v, d)
	}
}

// putByteOrder compiles binary.BigEndian.PutUint16(pkt[n:], x) and friends
// to a bounds-checked packet store.
func putByteOrder(size int64, big bool) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		s, x := args[len(args)-2], args[len(args)-1]
		if g.kindOf(s.Type()) != kSlice {
			g.errorf("encoding/binary works on slices of bytes in BPF")
			return
		}
		g.reg(x, asm.R1)
		if big {
			g.emit(asm.HostTo(asm.BE, asm.R1, asmSize(size)))
		}
		base, off := g.ea(g.sliceAddr(s), size)
		if g.whole(s, base, off, size) {
			g.emit(asm.StoreMem(base, off, asm.R1, asmSize(size)))
			return
		}
		for i := range size {
			g.emit(asm.StoreMem(base, off+int16(i), asm.R1, asm.Byte))
			g.emit(asm.RSh.Imm(asm.R1, 8))
		}
	}
}

// whole reports whether size bytes of the slice s, at base+off, can be read
// or written with one instruction. On the stack the verifier wants such an
// access at a multiple of its size, where encoding/binary is for numbers at
// any place; in the packet, a map value or a package-level variable it does
// not mind. A slice that is, or may be, of an array on a stack is done
// whole only where the place is known and fits.
func (g *fgen) whole(s ssa.Value, base asm.Register, off int16, size int64) bool {
	if size == 1 || g.sk(s).packet() {
		return true
	}
	if root, ok := g.si.roots[s]; ok && root == rootOwn {
		return true
	}
	return base == asm.R10 && int64(off)%size == 0
}

// byteSwap compiles bits.ReverseBytes16 and friends to the byte swap
// instruction. They turn the big-endian fields of a packet header into
// numbers, like ntohs and ntohl in C.
func byteSwap(size int64) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		d := g.out(v, asm.R1)
		if x := g.use(args[0], asm.R1); x != d {
			g.emit(asm.Mov.Reg(d, x))
		}
		g.emit(asm.HostTo(asm.BE, d, asmSize(size)))
		g.set(v, d)
	}
}

func funcName(f *ssa.Function) string {
	if f.Synthetic != "" && f.Signature.Recv() == nil {
		// What stands in for a method that is used as a value.
		if m, ok := f.Object().(*types.Func); ok {
			if recv := m.Signature().Recv(); recv != nil {
				t := recv.Type()
				if p, ok := t.(*types.Pointer); ok {
					t = p.Elem()
				}
				if n, ok := t.(*types.Named); ok {
					return n.Obj().Name() + "." + f.Name()
				}
			}
		}
	}
	if recv := f.Signature.Recv(); recv != nil {
		t := recv.Type()
		if p, ok := t.(*types.Pointer); ok {
			t = p.Elem()
		}
		if n, ok := t.(*types.Named); ok {
			return libName(f) + n.Obj().Name() + "." + f.Name()
		}
	}
	return libName(f) + f.Name()
}

// libName is the name of the package of f and a dot, if f is a function of
// a library.
func libName(f *ssa.Function) string {
	if o := f.Origin(); o != nil {
		f = o
	}
	if f.Pkg != nil && mainPkg != nil && f.Pkg != mainPkg && f.Parent() == nil {
		return f.Pkg.Pkg.Name() + "."
	}
	return ""
}

func (g *fgen) call(v *ssa.Call) {
	com := v.Common()
	if com.IsInvoke() {
		g.invoke(v)
		return
	}
	if b, ok := com.Value.(*ssa.Builtin); ok {
		switch b.Name() {
		case "delete":
			m := g.mapOf(com.Args[0])
			if m == nil {
				return
			}
			if m.Type == ebpf.Array || m.Type == ebpf.PerCPUArray {
				g.errorf("map %s: the slots of a //bpf:array map cannot be deleted; store the zero value instead", m.Name)
				return
			}
			if m.Object != "" {
				g.storageDelete(m, com.Args[1])
				return
			}
			if m.Type == ebpf.BloomFilter {
				g.errorf("map %s: nothing can be taken out of a //bpf:bloom set", m.Name)
				return
			}
			if m.Inner != nil {
				g.errorf("map %s: the maps in a map of maps are taken out from userland", m.Name)
				return
			}
			// Deleting from a nil map does nothing, as in Go.
			absent := g.e.newLabel(g.name)
			g.ptrTo(com.Args[1], asm.R2)
			g.mapArg(m, com.Args[0], asm.R1, absent)
			g.emit(asm.FnMapDeleteElem.Call())
			g.e.label(absent)
		case "min", "max":
			// The first value, replaced by each later one that is
			// smaller (or larger).
			_, signed := g.intInfo(v.Type())
			if g.kindOf(v.Type()) != kScalar || isPointer(v.Type()) {
				g.errorf("%s", why(v.Type()))
				return
			}
			keep := map[bool]asm.JumpOp{false: asm.JLE, true: asm.JSLE}[signed]
			if b.Name() == "max" {
				keep = map[bool]asm.JumpOp{false: asm.JGE, true: asm.JSGE}[signed]
			}
			g.reg(com.Args[0], asm.R0)
			for _, a := range com.Args[1:] {
				y := g.use(a, asm.R1)
				skip := g.e.newLabel(g.name)
				g.emit(keep.Reg(asm.R0, y, skip))
				g.emit(asm.Mov.Reg(asm.R0, y))
				g.e.label(skip)
			}
			g.set(v, asm.R0)
		case "println", "print":
			g.println(com.Args, b.Name() == "println")
		case "len", "cap":
			// A slice cannot be extended, so its capacity is its length.
			x := com.Args[0]
			if g.kindOf(x.Type()) != kSlice {
				g.errorf("%s is only supported on slices in BPF", b.Name())
				return
			}
			g.lenInto(x)
			g.set(v, asm.R0)
		case "copy":
			g.copySlices(v, com.Args[0], com.Args[1])
		case "recover":
			g.recoverCall(v)
		case "clear":
			g.clear(com.Args[0])
		default:
			g.errorf("builtin %s is not supported in BPF", b.Name())
		}
		return
	}
	callee, known := g.c.calleeOf(g.f, g.pk, com)
	if t := g.tails[v]; t != nil {
		// Nothing of this function is left to do once the other program
		// runs, so what it holds is given up first.
		g.loopLeave(nil)
		g.tailCall(t, com.Args[0])
		g.emit(asm.Ja.Label(g.panicLabel())) // an empty slot: calling nil
		return
	}
	if !known {
		g.errorf("a function that is called must be known when compiling in BPF: a function, a function literal, or a parameter that was given one where this function is called")
		return
	}
	if callee == nil {
		// Calling nil. What follows is never reached, but the verifier
		// wants to see a way to it.
		g.emit(asm.Mov.Imm(asm.R0, 0))
		g.emit(asm.JEq.Imm(asm.R0, 0, g.panicLabel()))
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
	if name, ok := g.c.kfuncs[origin]; ok {
		g.kfuncCall(v, name, com.Args)
		return
	}
	if !g.c.ours(callee) {
		g.errorf("%s is not available in BPF", key)
		return
	}
	g.callFn(v, callee, nil)
}

// callFn compiles the call v as a call of callee, a function of the package.
// recv is where the receiver is, for a method that is called through an
// interface: it is not among the arguments of the call then.
func (g *fgen) callFn(v *ssa.Call, callee *ssa.Function, recv *loc) {
	com := v.Common()

	// A call to another function of the package becomes a BPF-to-BPF call:
	// arguments in R1-R5, result in R0. The callee has its own R6-R9.
	var words []func(r asm.Register)
	viaPtr := g.c.resultPtr(g, callee)
	if viaPtr {
		// The callee stores its results in this frame, where the call's
		// value lives.
		dst := g.loc(v)
		words = append(words, func(r asm.Register) {
			g.emit(asm.Mov.Reg(r, asm.R10))
			g.emit(asm.Add.Imm(r, int32(dst.off)))
		})
	}
	if recv != nil {
		words = append(words, func(r asm.Register) { g.emit(asm.LoadMem(r, asm.R10, recv.off, asm.DWord)) })
	}
	passed, ok := g.callArgs(com)
	if !ok {
		return
	}
	for _, a := range passed {
		switch g.kindOf(a.Type()) {
		case kScalar:
			if local(a) && isAddr(a) {
				// A fixed place in this frame needs no scratch register,
				// and is better not kept in the frame: the body of a map
				// loop cannot store a pointer to the stack there.
				if at := g.addrOf(a); at.kind == aFrame && len(at.idx) == 0 && !at.kernel {
					words = append(words, func(r asm.Register) {
						g.emit(asm.Mov.Reg(r, asm.R10))
						g.emit(asm.Add.Imm(r, int32(at.off)))
					})
					continue
				}
			}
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
			for i := range int16(sliceWords) {
				words = append(words, func(r asm.Register) {
					if nilSlice(a) {
						g.emit(asm.Mov.Imm(r, 0))
						return
					}
					g.emit(asm.LoadMem(r, asm.R10, g.loc(a).off+8*i, asm.DWord))
				})
			}
		case kAgg:
			// A struct or array is passed as a pointer to its memory; the
			// callee makes its own copy.
			base, off := g.mem(a)
			if base != asm.R10 {
				l := g.temp(8)
				g.emit(asm.Mov.Reg(asm.R1, base))
				g.emit(asm.Add.Imm(asm.R1, int32(off)))
				g.emit(asm.StoreMem(asm.R10, l.off, asm.R1, asm.DWord))
				words = append(words, func(r asm.Register) { g.emit(asm.LoadMem(r, asm.R10, l.off, asm.DWord)) })
				continue
			}
			words = append(words, func(r asm.Register) {
				g.emit(asm.Mov.Reg(r, asm.R10))
				g.emit(asm.Add.Imm(r, int32(off)))
			})
		default:
			g.errorf("%s", why(a.Type()))
			return
		}
	}
	if g.c.recovers(callee) {
		// Called and not deferred: there is no panic to ask about.
		calm := g.temp(8)
		g.emit(storeImm(calm.off, 0))
		words = append(words, func(r asm.Register) {
			g.emit(asm.Mov.Reg(r, asm.R10))
			g.emit(asm.Add.Imm(r, int32(calm.off)))
		})
	}
	if len(words) > 5 {
		// Only five registers carry arguments. Keep four, and pass the
		// rest in a block in this frame that the fifth points to.
		rest := words[4:]
		block := g.temp(8 * len(rest))
		for i, w := range rest {
			w(asm.R1)
			g.emit(asm.StoreMem(asm.R10, block.off+int16(8*i), asm.R1, asm.DWord))
		}
		words = append(words[:4:4], func(r asm.Register) {
			g.emit(asm.Mov.Reg(r, asm.R10))
			g.emit(asm.Add.Imm(r, int32(block.off)))
		})
	}
	for i, w := range words {
		w(asm.R1 + asm.Register(i))
	}
	pk := g.calleeVariant(com)
	g.emit(asm.Call.Label(variantName(callee, pk)))
	if g.c.mayPanic(callee) {
		// The callee panicked: so does this function.
		g.emit(asm.JNE.Imm(asm.R0, 0, g.panicLabel()))
	}
	if !viaPtr && g.kindOf(v.Type()) == kScalar {
		g.set(v, asm.R0)
	}
	// A memory slice that comes back as a range of the array of one of
	// the arguments (see sliceInfo): fill in the array.
	res := g.c.slices(callee, pk)
	off := int16(0)
	results := callee.Signature.Results()
	for i := range results.Len() {
		if j := res.alias[i]; j >= 0 && res.results[i] == sMem {
			if !nilSlice(com.Args[j]) {
				g.emit(asm.LoadMem(asm.R1, asm.R10, g.loc(com.Args[j]).off, asm.DWord))
				g.emit(asm.StoreMem(asm.R10, g.loc(v).off+off, asm.R1, asm.DWord))
			}
		}
		off += int16(g.slotSize(results.At(i).Type()))
	}
	g.callees = append(g.callees, target{callee, pk})
}
