package compiler

import (
	"go/token"

	"github.com/cilium/ebpf/asm"
	"golang.org/x/tools/go/ssa"
)

// A string is compiled as a slice of bytes that is never written to: three
// words, of the packet kind or the memory kind (see slices.go), depending on
// where its bytes are. A string constant is a memory slice of the data map.
// string(b) does not copy: it is b under another type.
//
// What strings add to slices is comparison.

// How two strings are compared.
const (
	eqAll    = iota // a == b
	eqPrefix        // a starts with b
	eqSuffix        // a ends with b
)

// needsConst reports whether the string constant operand v of ins has to
// exist as a slice. Where the bytes are compiled into the instructions it
// does not.
func (g *fgen) needsConst(ins ssa.Instruction, v ssa.Value) bool {
	switch ins := ins.(type) {
	case *ssa.BinOp:
		return ins.Op != token.EQL && ins.Op != token.NEQ
	case *ssa.Call:
		if _, ok := isPrintf(ins); ok {
			return false
		}
		if b, ok := ins.Common().Value.(*ssa.Builtin); ok {
			return b.Name() != "print" && b.Name() != "println"
		}
		if callee := ins.Common().StaticCallee(); callee != nil {
			switch callee.RelString(nil) {
			case "strings.HasPrefix", "bytes.Equal",
				"strings.Index", "strings.Contains", "strings.Cut", "strings.TrimPrefix",
				"strings.LastIndex", "strings.Count",
				"strings.IndexAny", "strings.ContainsAny", "strings.Trim", "strings.TrimLeft", "strings.TrimRight",
				"bytes.IndexAny", "bytes.ContainsAny", "bytes.Trim", "bytes.TrimLeft", "bytes.TrimRight":
				return v != ins.Common().Args[1]
			}
		}
	}
	return true
}

// stringConsts makes a slice in the frame for each string constant of the
// function that is used as a value. They are made once, on entry, so that
// they exist on every path.
func (g *fgen) stringConsts() {
	made := map[string]loc{}
	var ops []*ssa.Value
	for _, b := range g.f.Blocks {
		for _, ins := range b.Instrs {
			ops = ins.Operands(ops[:0])
			for _, op := range ops {
				if *op == nil {
					continue
				}
				s, ok := strConst(*op)
				if !ok || !g.needsConst(ins, *op) {
					continue
				}
				l, ok := made[s]
				if !ok {
					l = g.alloc(8 * sliceWords)
					made[s] = l
					off := g.c.stringData(s)
					g.emit(asm.LoadMapValue(asm.R1, 0, uint32(off)).WithReference(DataMap))
					g.emit(asm.StoreMem(asm.R10, l.off, asm.R1, asm.DWord))
					g.emit(storeImm(l.off+8, 0))
					g.emit(storeImm(l.off+16, int64(len(s))))
				}
				g.locs[*op] = l
			}
		}
	}
}

// quietly compiles f with every bounds check that would panic jumping to
// label instead. It is for checks that cannot fail because the length was
// tested first, but that the verifier still wants to see.
func (g *fgen) quietly(label string, f func()) {
	saved, checked := g.failTo, g.pktChecked
	g.failTo, g.pktChecked = label, map[ssa.Value]int64{}
	f()
	g.failTo, g.pktChecked = saved, checked
}

// bytesEqual leaves 1 in R0 if the strings or byte slices a and b are equal
// (or a starts or ends with b), and 0 if not.
func (g *fgen) bytesEqual(a, b ssa.Value, mode int) {
	if g.memSize(elemOf(a.Type())) != 1 || g.memSize(elemOf(b.Type())) != 1 {
		g.errorf("only strings and slices of bytes can be compared in BPF")
		return
	}
	if mode == eqAll {
		// Equality goes both ways: have the constant second.
		if _, ok := a.(*ssa.Const); ok {
			a, b = b, a
		}
	}
	bool01 := func(op asm.JumpOp, n int32) {
		// R0 = R0 op n
		yes := g.e.newLabel(g.name)
		g.emit(asm.Mov.Reg(asm.R1, asm.R0))
		g.emit(asm.Mov.Imm(asm.R0, 1))
		g.emit(op.Imm(asm.R1, n, yes))
		g.emit(asm.Mov.Imm(asm.R0, 0))
		g.e.label(yes)
	}
	switch {
	case nilSlice(b):
		// Everything starts and ends with the empty string.
		if mode == eqAll {
			g.lenInto(a)
			bool01(asm.JEq, 0)
		} else {
			g.emit(asm.Mov.Imm(asm.R0, 1))
		}
		return
	case nilSlice(a):
		// Only the empty string is a part of the empty string.
		g.lenOf(b)
		bool01(asm.JEq, 0)
		return
	}
	ne, done := g.e.newLabel(g.name), g.e.newLabel(g.name)
	finish := func() {
		g.emit(asm.Mov.Imm(asm.R0, 1))
		g.emit(asm.Ja.Label(done))
		g.e.label(ne)
		g.emit(asm.Mov.Imm(asm.R0, 0))
		g.e.label(done)
	}

	if s, ok := strConst(b); ok && mode != eqSuffix {
		// The bytes of a constant are compared one by one, without a
		// loop and without reading the constant.
		n := int32(len(s))
		g.lenInto(a)
		if mode == eqAll {
			g.emit(asm.JNE.Imm(asm.R0, n, ne))
		} else {
			g.emit(asm.JLT.Imm(asm.R0, n, ne))
		}
		g.quietly(ne, func() {
			first := g.sliceAddr(a)
			base, off := g.ea(first, int64(n))
			for i := range len(s) {
				g.emit(asm.LoadMem(asm.R1, base, off+int16(i), asm.Byte))
				g.emit(asm.JNE.Imm(asm.R1, int32(s[i]), ne))
			}
		})
		finish()
		return
	}

	n, i, skip := g.temp(8), g.temp(8), g.temp(8)
	g.lenInto(b)
	g.emit(asm.StoreMem(asm.R10, n.off, asm.R0, asm.DWord))
	g.lenInto(a)
	g.emit(asm.LoadMem(asm.R2, asm.R10, n.off, asm.DWord))
	g.emit(storeImm(skip.off, 0))
	switch mode {
	case eqAll:
		g.emit(asm.JNE.Reg(asm.R0, asm.R2, ne))
	case eqPrefix:
		g.emit(asm.JLT.Reg(asm.R0, asm.R2, ne))
	case eqSuffix:
		g.emit(asm.JLT.Reg(asm.R0, asm.R2, ne))
		g.emit(asm.Sub.Reg(asm.R0, asm.R2))
		g.emit(asm.StoreMem(asm.R10, skip.off, asm.R0, asm.DWord))
	}
	g.emit(storeImm(i.off, 0))
	loop, eq := g.e.newLabel(g.name), g.e.newLabel(g.name)
	g.e.label(loop)
	g.emit(asm.LoadMem(asm.R4, asm.R10, i.off, asm.DWord))
	g.emit(asm.LoadMem(asm.R1, asm.R10, n.off, asm.DWord))
	g.emit(asm.JGE.Reg(asm.R4, asm.R1, eq))
	g.quietly(ne, func() {
		g.emit(asm.LoadMem(asm.R1, asm.R10, skip.off, asm.DWord))
		g.emit(asm.Add.Reg(asm.R4, asm.R1))
		g.elemPtr(a, 1)
		g.emit(asm.LoadMem(asm.R1, asm.R0, 0, asm.Byte))
		g.emit(asm.LoadMem(asm.R4, asm.R10, i.off, asm.DWord))
		g.elemPtr(b, 1)
		g.emit(asm.LoadMem(asm.R2, asm.R0, 0, asm.Byte))
	})
	g.emit(asm.JNE.Reg(asm.R1, asm.R2, ne))
	g.emit(asm.LoadMem(asm.R4, asm.R10, i.off, asm.DWord))
	g.emit(asm.Add.Imm(asm.R4, 1))
	g.emit(asm.StoreMem(asm.R10, i.off, asm.R4, asm.DWord))
	g.emit(asm.Ja.Label(loop))
	g.e.label(eq)
	finish()
}

// indexByte leaves in R0 the index of the first byte of s that is c (a
// constant if cv is nil), or the length of s if there is none and orLen is
// set, or -1.
func (g *fgen) indexByte(s ssa.Value, cv ssa.Value, c byte, orLen bool) {
	if g.memSize(elemOf(s.Type())) != 1 {
		g.errorf("only strings and slices of bytes can be searched in BPF")
		return
	}
	none := func() {
		if orLen {
			g.lenInto(s)
		} else {
			g.emit(asm.Mov.Imm(asm.R0, -1))
		}
	}
	if nilSlice(s) {
		none()
		return
	}
	n, i, want := g.temp(8), g.temp(8), g.temp(8)
	if cv != nil {
		g.emit(asm.StoreMem(asm.R10, want.off, g.use(cv, asm.R1), asm.DWord))
	}
	g.lenInto(s)
	g.emit(asm.StoreMem(asm.R10, n.off, asm.R0, asm.DWord))
	g.emit(storeImm(i.off, 0))
	loop, found, missing, done := g.e.newLabel(g.name), g.e.newLabel(g.name), g.e.newLabel(g.name), g.e.newLabel(g.name)
	g.e.label(loop)
	g.emit(asm.LoadMem(asm.R4, asm.R10, i.off, asm.DWord))
	g.emit(asm.LoadMem(asm.R1, asm.R10, n.off, asm.DWord))
	g.emit(asm.JGE.Reg(asm.R4, asm.R1, missing))
	g.quietly(missing, func() { g.elemPtr(s, 1) })
	g.emit(asm.LoadMem(asm.R1, asm.R0, 0, asm.Byte))
	if cv != nil {
		g.emit(asm.LoadMem(asm.R2, asm.R10, want.off, asm.DWord))
		g.emit(asm.And.Imm(asm.R2, 0xff))
		g.emit(asm.JEq.Reg(asm.R1, asm.R2, found))
	} else {
		g.emit(asm.JEq.Imm(asm.R1, int32(c), found))
	}
	g.emit(asm.LoadMem(asm.R4, asm.R10, i.off, asm.DWord))
	g.emit(asm.Add.Imm(asm.R4, 1))
	g.emit(asm.StoreMem(asm.R10, i.off, asm.R4, asm.DWord))
	g.emit(asm.Ja.Label(loop))
	g.e.label(missing)
	none()
	g.emit(asm.Ja.Label(done))
	g.e.label(found)
	// The verifier has followed the loop once for each place the byte can
	// be at, and here it knows which place that is. It would go on to
	// check everything that follows once for each of them. Reading the
	// index back as part of a word on the stack makes it forget the
	// number, so that all of them continue as one.
	g.emit(asm.LoadMem(asm.R0, asm.R10, i.off, asm.DWord))
	g.emit(asm.StoreMem(asm.R10, want.off+4, asm.R0, asm.Word))
	g.emit(asm.LoadMem(asm.R0, asm.R10, want.off+4, asm.Word))
	g.e.label(done)
}

func equalIntrinsic(mode int) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		g.bytesEqual(args[0], args[1], mode)
		g.set(v, asm.R0)
	}
}

func indexByte(g *fgen, v *ssa.Call, args []ssa.Value) {
	g.indexByte(args[0], args[1], 0, false)
	g.set(v, asm.R0)
}

// cstring compiles bpf.CString(b): b up to its first zero byte, which is
// how the kernel keeps names.
func cstring(g *fgen, v *ssa.Call, args []ssa.Value) {
	b, dst := args[0], g.loc(v)
	if nilSlice(b) {
		g.zero(dst)
		return
	}
	g.indexByte(b, nil, 0, true)
	src := g.loc(b)
	if g.sk(b).packet() {
		short := g.e.newLabel(g.name)
		g.third(asm.R2, src)
		g.emit(asm.JLE.Reg(asm.R0, asm.R2, short))
		g.emit(asm.Mov.Reg(asm.R0, asm.R2))
		g.e.label(short)
		g.emit(asm.StoreMem(asm.R10, dst.off+16, asm.R0, asm.DWord))
		g.copyMem(asm.R10, dst.off, asm.R10, src.off, 16, 8)
		return
	}
	// The new end is lo plus the length. The verifier cannot see that it
	// is before the old end, so say it in a way it can follow.
	g.emit(asm.LoadMem(asm.R1, asm.R10, src.off+8, asm.DWord))
	g.third(asm.R2, src)
	g.emit(asm.Add.Reg(asm.R0, asm.R1))
	fits := g.e.newLabel(g.name)
	g.emit(asm.JLE.Reg(asm.R0, asm.R2, fits))
	g.emit(asm.Mov.Reg(asm.R0, asm.R2))
	g.e.label(fits)
	g.emit(asm.StoreMem(asm.R10, dst.off+16, asm.R0, asm.DWord))
	g.copyMem(asm.R10, dst.off, asm.R10, src.off, 16, 8)
}

func init() {
	intrinsics["bytes.Equal"] = equalIntrinsic(eqAll)
	intrinsics["bytes.HasPrefix"] = equalIntrinsic(eqPrefix)
	intrinsics["bytes.HasSuffix"] = equalIntrinsic(eqSuffix)
	intrinsics["strings.HasPrefix"] = equalIntrinsic(eqPrefix)
	intrinsics["strings.HasSuffix"] = equalIntrinsic(eqSuffix)
	intrinsics["bytes.IndexByte"] = indexByte
	intrinsics["strings.IndexByte"] = indexByte
	intrinsics[BPFPkg+".CString"] = cstring
}
