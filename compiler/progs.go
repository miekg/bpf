package compiler

import (
	"go/constant"
	"go/types"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/tools/go/ssa"

	"github.com/miekg/bpf/rt"
)

// Helpers that belong to one kind of program.

// sleeping wraps the intrinsic of a helper that may sleep, which only a
// sleepable program can call.
func sleeping(in intrinsic) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		if !g.c.sleepable {
			g.errorf("this helper may sleep, which only a sleepable program can do: write the directive as //bpf:lsm.s, //bpf:fentry.s, //bpf:fexit.s, //bpf:uprobe.s, //bpf:uretprobe.s or //bpf:iter.s")
			return
		}
		in(g, v, args)
	}
}

// skbLoad compiles bpf.SkbLoad(ctx, offset, &dst): bpf_skb_load_bytes.
func skbLoad(g *fgen, v *ssa.Call, args []ssa.Value) {
	elem := args[2].Type().Underlying().(*types.Pointer).Elem()
	if !g.c.plain(elem) {
		g.errorf("the destination must point to integers, arrays or structs of them, not %s", elem)
		return
	}
	switch g.c.progType {
	case ebpf.SocketFilter, ebpf.SchedCLS, ebpf.CGroupSKB:
	default:
		g.errorf("bpf.SkbLoad is for programs that get a *bpf.SKB")
		return
	}
	l := g.temp(8)
	g.emit(asm.StoreMem(asm.R10, l.off, g.use(args[2], asm.R1), asm.DWord))
	g.reg(args[1], asm.R2)
	g.reg(args[0], asm.R1)
	g.emit(asm.LoadMem(asm.R3, asm.R10, l.off, asm.DWord))
	g.emit(asm.Mov.Imm(asm.R4, int32(g.memSize(elem))))
	g.emit(asm.FnSkbLoadBytes.Call())
	g.result(v)
}

// sockOpsFlags compiles ctx.SetCallbacks(flags): bpf_sock_ops_cb_flags_set.
func sockOpsFlags(g *fgen, v *ssa.Call, args []ssa.Value) {
	g.reg(args[1], asm.R2)
	g.reg(args[0], asm.R1)
	g.emit(asm.FnSockOpsCbFlagsSet.Call())
	g.result(v)
}

// An iterator program writes what userland reads to a seq_file, which the
// kernel hands it as ctx->meta->seq. meta is the first thing in every
// iterator context.

// isIter reports whether the program being compiled is an iterator, and
// complains for fn if it is not.
func (g *fgen) isIter(fn string) bool {
	if g.c.progType != ebpf.Tracing || g.c.attachType != ebpf.AttachTraceIter {
		g.errorf("bpf.%s is for //bpf:iter programs", fn)
		return false
	}
	return true
}

// seqFile loads the seq_file of an iterator program into r. scratch-free:
// only r is written.
func (g *fgen) seqFile(ctx ssa.Value, r asm.Register) {
	c := g.use(ctx, r)
	g.emit(asm.LoadMem(r, c, 0, asm.DWord)) // meta
	g.e.relos = append(g.e.relos, rt.Relo{Insn: len(g.e.insns), Offset: true,
		Fields: []rt.FieldRef{{Struct: "bpf_iter_meta", Member: "seq"}}})
	g.emit(asm.LoadMem(r, r, 0, asm.DWord))
}

// seqWrite compiles bpf.SeqWrite(ctx, &v): the bytes of v go to the reader.
func seqWrite(g *fgen, v *ssa.Call, args []ssa.Value) {
	if !g.isIter("SeqWrite") {
		return
	}
	elem := args[1].Type().Underlying().(*types.Pointer).Elem()
	if !g.c.plain(elem) {
		g.errorf("bpf.SeqWrite writes integers, arrays and structs of them, not %s", elem)
		return
	}
	l := g.temp(8)
	g.emit(asm.StoreMem(asm.R10, l.off, g.use(args[1], asm.R1), asm.DWord))
	g.seqFile(args[0], asm.R1)
	g.emit(asm.LoadMem(asm.R2, asm.R10, l.off, asm.DWord))
	g.emit(asm.Mov.Imm(asm.R3, int32(g.memSize(elem))))
	g.emit(asm.FnSeqWrite.Call())
	g.result(v)
}

// seqNum compiles bpf.SeqNum(ctx): how many objects the run has seen
// before this one.
func seqNum(g *fgen, v *ssa.Call, args []ssa.Value) {
	if !g.isIter("SeqNum") {
		return
	}
	c := g.use(args[0], asm.R1)
	g.emit(asm.LoadMem(asm.R1, c, 0, asm.DWord))
	g.e.relos = append(g.e.relos, rt.Relo{Insn: len(g.e.insns), Offset: true,
		Fields: []rt.FieldRef{{Struct: "bpf_iter_meta", Member: "seq_num"}}})
	g.emit(asm.LoadMem(asm.R1, asm.R1, 0, asm.DWord))
	g.set(v, asm.R1)
}

// sprintfBuf compiles bpf.Sprintf(&buf, format, values...): text in an array of
// bytes. The kernel's helper wants the format where it cannot change, which
// is the read-only data map, and the values in an array on the stack.
func sprintfBuf(g *fgen, v *ssa.Call, args []ssa.Value) {
	format, ok := args[1].(*ssa.Const)
	if !ok || format.Value == nil || format.Value.Kind() != constant.String {
		g.errorf("the format of bpf.Sprintf must be a constant string")
		return
	}
	arr, isArray := args[0].Type().Underlying().(*types.Pointer).Elem().Underlying().(*types.Array)
	if !isArray || g.memSize(arr.Elem()) != 1 || arr.Len() == 0 {
		g.errorf("bpf.Sprintf writes into an array of bytes: pass a pointer to one, as in bpf.Sprintf(&buf, ...)")
		return
	}
	vals := g.printfArgs[v]
	out, ok := g.kernelFormat("bpf.Sprintf", constant.StringVal(format.Value), vals)
	if !ok {
		return
	}
	if len(vals) > 12 {
		g.errorf("bpf.Sprintf: at most twelve values can be given at once")
		return
	}
	data := g.temp(8 * max(len(vals), 1))
	for i, a := range vals {
		if g.kindOf(a.Type()) != kScalar {
			g.errorf("%s", why(a.Type()))
			return
		}
		g.emit(asm.StoreMem(asm.R10, data.off+int16(8*i), g.use(a, asm.R1), asm.DWord))
	}
	size := int32(arr.Len())
	g.reg(args[0], asm.R1)
	g.emit(asm.Mov.Imm(asm.R2, size))
	off := g.c.constString(out)
	g.emit(asm.LoadMapValue(asm.R3, 0, uint32(off)).WithReference(RoDataMap))
	g.emit(asm.Mov.Reg(asm.R4, asm.R10))
	g.emit(asm.Add.Imm(asm.R4, int32(data.off)))
	g.emit(asm.Mov.Imm(asm.R5, int32(8*len(vals))))
	g.emit(asm.FnSnprintf.Call())
	// The helper says how long the text is with the zero byte behind it,
	// cut off or not. What is in the array is at most the array.
	fits, some := g.e.newLabel(g.name), g.e.newLabel(g.name)
	g.emit(asm.JSGT.Imm(asm.R0, 0, some))
	g.emit(asm.Mov.Imm(asm.R0, 1))
	g.e.label(some)
	g.emit(asm.JLE.Imm(asm.R0, size, fits))
	g.emit(asm.Mov.Imm(asm.R0, size))
	g.e.label(fits)
	g.emit(asm.Sub.Imm(asm.R0, 1))
	g.set(v, asm.R0)
}

// seqPrintf compiles bpf.SeqPrintf(ctx, format, values...): text for the
// reader. The values go in an array on the stack.
func seqPrintf(g *fgen, v *ssa.Call, args []ssa.Value) {
	if !g.isIter("SeqPrintf") {
		return
	}
	format, ok := args[1].(*ssa.Const)
	if !ok || format.Value == nil || format.Value.Kind() != constant.String {
		g.errorf("the format of bpf.SeqPrintf must be a constant string")
		return
	}
	vals := g.printfArgs[v]
	out, ok := g.kernelFormat("bpf.SeqPrintf", constant.StringVal(format.Value), vals)
	if !ok {
		return
	}
	if len(vals) > 12 {
		g.errorf("bpf.SeqPrintf: at most twelve values can be printed at once")
		return
	}
	arr := g.temp(8 * max(len(vals), 1))
	for i, a := range vals {
		if g.kindOf(a.Type()) != kScalar {
			g.errorf("%s", why(a.Type()))
			return
		}
		g.emit(asm.StoreMem(asm.R10, arr.off+int16(8*i), g.use(a, asm.R1), asm.DWord))
	}
	g.seqFile(args[0], asm.R1)
	off := g.c.stringData(out)
	g.emit(asm.LoadMapValue(asm.R2, 0, uint32(off)).WithReference(DataMap))
	g.emit(asm.Mov.Imm(asm.R3, int32(len(out)+1)))
	g.emit(asm.Mov.Reg(asm.R4, asm.R10))
	g.emit(asm.Add.Imm(asm.R4, int32(arr.off)))
	g.emit(asm.Mov.Imm(asm.R5, int32(8*len(vals))))
	g.emit(asm.FnSeqPrintf.Call())
	g.result(v)
}
