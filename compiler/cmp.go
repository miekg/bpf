package compiler

import (
	"fmt"
	"go/types"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/tools/go/ssa"

	"github.com/miekg/bpf/rt"
)

// Package cmp, and the builtin clear.

func init() {
	intrinsics["cmp.Compare"] = cmpCompare
	intrinsics["cmp.Less"] = cmpLess
	intrinsics["cmp.Or"] = cmpOr
}

// ordered leaves -1, 0 or 1 in R0: how x sorts against y. Both are numbers
// or both are strings.
func (g *fgen) ordered(x, y ssa.Value) bool {
	t := x.Type()
	if isString(t) {
		g.bytesCompare(x, y)
		return true
	}
	if g.kindOf(t) != kScalar || isPointer(t) {
		g.errorf("package cmp compares integers and strings in BPF, not %s", types.TypeString(t, types.RelativeTo(g.c.pkg.Types)))
		return false
	}
	_, signed := g.intInfo(t)
	less := map[bool]asm.JumpOp{false: asm.JLT, true: asm.JSLT}[signed]
	a := g.use(x, asm.R1)
	if a != asm.R1 {
		g.emit(asm.Mov.Reg(asm.R1, a))
	}
	b := g.use(y, asm.R2)
	done := g.e.newLabel(g.name)
	g.emit(asm.Mov.Imm(asm.R0, 0))
	g.emit(asm.JEq.Reg(asm.R1, b, done))
	g.emit(asm.Mov.Imm(asm.R0, -1))
	g.emit(less.Reg(asm.R1, b, done))
	g.emit(asm.Mov.Imm(asm.R0, 1))
	g.e.label(done)
	return true
}

// cmpCompare compiles cmp.Compare(x, y).
func cmpCompare(g *fgen, v *ssa.Call, args []ssa.Value) {
	if g.ordered(args[0], args[1]) {
		g.set(v, asm.R0)
	}
}

// cmpLess compiles cmp.Less(x, y): the sign of the comparison.
func cmpLess(g *fgen, v *ssa.Call, args []ssa.Value) {
	if !g.ordered(args[0], args[1]) {
		return
	}
	g.emit(asm.RSh.Imm(asm.R0, 63)) // -1 has the top bit, 0 and 1 do not
	g.set(v, asm.R0)
}

// findOrs looks for calls to cmp.Or and takes apart the slice that Go builds
// for its arguments, as findPrintfs does:
//
//	t0 = new [2]int
//	*(&t0[0]) = a
//	*(&t0[1]) = b
//	cmp.Or(t0[:]...)
//
// None of that is compiled; the call gets a and b directly.
func (g *fgen) findOrs() {
	for _, b := range g.f.Blocks {
		for _, ins := range b.Instrs {
			call, ok := ins.(*ssa.Call)
			if !ok {
				continue
			}
			callee := call.Common().StaticCallee()
			if callee == nil || callee.Origin() == nil || callee.Origin().RelString(nil) != "cmp.Or" {
				continue
			}
			sl, ok := call.Common().Args[0].(*ssa.Slice)
			if !ok {
				if _, isNil := call.Common().Args[0].(*ssa.Const); !isNil {
					g.c.errorf(call.Pos(), "cmp.Or: pass the values directly, not a slice")
				}
				g.orArgs[call] = nil // cmp.Or(): the zero value
				continue
			}
			alloc, ok := sl.X.(*ssa.Alloc)
			if !ok {
				g.c.errorf(call.Pos(), "cmp.Or: pass the values directly, not a slice")
				continue
			}
			arr := alloc.Type().Underlying().(*types.Pointer).Elem().Underlying().(*types.Array)
			args := make([]ssa.Value, arr.Len())
			g.skip[alloc], g.skip[sl] = true, true
			for _, ref := range *alloc.Referrers() {
				ia, ok := ref.(*ssa.IndexAddr)
				if !ok {
					continue
				}
				idx, _ := ia.Index.(*ssa.Const)
				for _, r2 := range *ia.Referrers() {
					if st, ok := r2.(*ssa.Store); ok && idx != nil {
						g.skip[st] = true
						g.fwd[st] = call
						args[idx.Int64()] = st.Val
					}
				}
			}
			for i, a := range args {
				if a == nil {
					g.c.errorf(call.Pos(), "cmp.Or: cannot tell what argument %d is", i+1)
				}
			}
			g.orArgs[call] = args
		}
	}
}

// cmpOr compiles cmp.Or(a, b, ...): the first value that is not zero.
func cmpOr(g *fgen, v *ssa.Call, _ []ssa.Value) {
	if g.kindOf(v.Type()) != kScalar || isPointer(v.Type()) {
		g.errorf("cmp.Or picks between integers in BPF, not %s", types.TypeString(v.Type(), types.RelativeTo(g.c.pkg.Types)))
		return
	}
	vals := g.orArgs[v]
	g.emit(asm.Mov.Imm(asm.R0, 0))
	done := g.e.newLabel(g.name)
	for i, a := range vals {
		if a == nil {
			return
		}
		g.reg(a, asm.R0)
		if i+1 < len(vals) {
			g.emit(asm.JNE.Imm(asm.R0, 0, done))
		}
	}
	g.e.label(done)
	g.set(v, asm.R0)
}

// clear compiles the builtin: every element of a slice set to zero, or every
// entry taken out of a map.
func (g *fgen) clear(x ssa.Value) {
	if _, ok := x.Type().Underlying().(*types.Map); ok {
		g.clearMap(x)
		return
	}
	if !isSlice(x.Type()) || isString(x.Type()) {
		g.errorf("clear works on slices and maps in BPF")
		return
	}
	if nilSlice(x) {
		return
	}
	elem := elemOf(x.Type())
	es, align := g.memSize(elem), g.alignOf(elem)
	if g.sk(x).packet() {
		align = 1
	}
	if es == 0 {
		return
	}
	n, i := g.temp(8), g.temp(8)
	g.lenInto(x)
	g.st(n, asm.R0)
	g.emit(storeImm(i.off, 0))
	loop, done := g.e.newLabel(g.name), g.e.newLabel(g.name)
	g.e.label(loop)
	g.ld(asm.R4, i)
	g.ld(asm.R1, n)
	g.emit(asm.JGE.Reg(asm.R4, asm.R1, done))
	// The index was just checked against the length, so the check in
	// elemPtr, which the verifier wants to see, never fails.
	g.quietly(done, func() { g.elemPtr(x, es) })
	g.zeroMem(asm.R0, 0, es, align)
	g.ld(asm.R4, i)
	g.emit(asm.Add.Imm(asm.R4, 1))
	g.st(i, asm.R4)
	g.emit(asm.Ja.Label(loop))
	g.e.label(done)
}

// clearMap compiles clear(m). The kernel goes through the map and calls a
// function of the program for every entry; that function is three
// instructions, as it is called with the map and the key where the helper
// that deletes wants them. It is put behind the function being compiled, by
// clearFuncs.
func (g *fgen) clearMap(x ssa.Value) {
	m := g.mapOf(x)
	if m == nil {
		return
	}
	switch {
	case m.outer != nil || m.Inner != nil:
		g.errorf("map %s: clear does not work on a map of maps, nor on the maps in it", outerName(m))
		return
	case m.Object != "":
		g.errorf("map %s: clear does not work on a map that is kept per kernel object; delete the entry of the object at hand", m.Name)
		return
	}
	switch m.Type {
	case ebpf.Hash, ebpf.LRUHash, ebpf.PerCPUHash, ebpf.LRUCPUHash:
	case ebpf.Array, ebpf.PerCPUArray:
		g.errorf("map %s: the slots of a //bpf:array map cannot be deleted; store the zero value instead", m.Name)
		return
	default:
		g.errorf("map %s: the kernel cannot go through the entries of this kind of map", m.Name)
		return
	}
	name := fmt.Sprintf("%s.clear%d", g.name, len(g.clears))
	g.clears = append(g.clears, name)
	g.mapPtr(m, asm.R1)
	fn := asm.LoadImm(asm.R2, -1, asm.DWord).WithReference(name)
	fn.Src = asm.PseudoFunc
	g.emit(fn)
	g.emit(asm.Mov.Imm(asm.R3, 0))
	g.emit(asm.Mov.Imm(asm.R4, 0))
	g.emit(asm.FnForEachMapElem.Call())
}

func outerName(m *Map) string {
	if m.outer != nil {
		return m.outer.Name
	}
	return m.Name
}

// clearFuncs emits the functions that clearMap refers to.
func (g *fgen) clearFuncs() {
	for _, name := range g.clears {
		g.e.funcs = append(g.e.funcs, rt.Func{Insn: len(g.e.insns), Name: name, Params: []rt.Param{
			{Name: "map", Pointer: true}, {Name: "key", Pointer: true}, {Name: "value", Pointer: true}, {Name: "frame", Pointer: true},
		}})
		g.e.label(name)
		g.emit(asm.FnMapDeleteElem.Call()) // R1 is the map and R2 the key
		g.emit(asm.Mov.Imm(asm.R0, 0))     // on to the next entry
		g.emit(asm.Return())
	}
}
