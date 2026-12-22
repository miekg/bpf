package compiler

import (
	"github.com/cilium/ebpf/asm"
	"golang.org/x/tools/go/ssa"
)

// Package slices: Index, Contains, Equal, Reverse, Min and Max, on slices of
// integers. The loops follow the rules at the top of strfuncs.go.

// intSlice reports the size and signedness of the elements of s, a slice of
// integers; anything else is an error.
func (g *fgen) intSlice(fn string, s ssa.Value) (es int64, signed, ok bool) {
	if g.kindOf(s.Type()) == kSlice && !isString(s.Type()) {
		if elem := elemOf(s.Type()); g.kindOf(elem) == kScalar && !isPointer(elem) {
			es, signed = g.intInfo(elem)
			return es, signed, true
		}
	}
	g.errorf("%s works on slices of integers in BPF", fn)
	return 0, false, false
}

// differ turns R1 into 1 if it is not zero. It uses R2.
func (g *fgen) differ() {
	g.emit(asm.Mov.Reg(asm.R2, asm.R1))
	g.emit(asm.Neg.Imm(asm.R2, 0))
	g.emit(asm.Or.Reg(asm.R1, asm.R2)) // the top bit of x | -x
	g.emit(asm.RSh.Imm(asm.R1, 63))
}

// slicesIndex compiles slices.Index(s, v), and slices.Contains if contains
// is set. It goes through all of s and keeps the first place it saw v at.
func slicesIndex(fn string, contains bool) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		s := args[0]
		es, _, ok := g.intSlice(fn, s)
		if !ok {
			return
		}
		first := g.temp(8)
		g.emit(storeImm(first.off, 0)) // one more than the index: 0 is none
		if !nilSlice(s) {
			n, i, want := g.temp(8), g.temp(8), g.temp(8)
			g.reg(args[1], asm.R1)
			g.st(want, asm.R1)
			g.lenInto(s)
			g.st(n, asm.R0)
			g.emit(storeImm(i.off, 0))
			loop, out := g.e.newLabel(g.name), g.e.newLabel(g.name)
			g.e.label(loop)
			g.ld(asm.R4, i)
			g.bound(asm.R1, n)
			g.emit(asm.JGE.Reg(asm.R4, asm.R1, out))
			g.quietly(out, func() { g.elemPtr(s, es) })
			g.emit(asm.LoadMem(asm.R1, asm.R0, 0, asmSize(es)))
			g.norm(asm.R1, elemOf(s.Type()))
			g.ld(asm.R2, want)
			g.emit(asm.Xor.Reg(asm.R1, asm.R2))
			g.differ()
			g.emit(asm.Xor.Imm(asm.R1, 1)) // 1 if this is v
			// first += is v * (first == 0) * (i + 1)
			g.ld(asm.R3, first)
			g.emit(asm.Mov.Reg(asm.R4, asm.R3))
			g.emit(asm.Sub.Imm(asm.R4, 1))
			g.emit(asm.RSh.Imm(asm.R4, 63))
			g.emit(asm.And.Reg(asm.R1, asm.R4))
			g.ld(asm.R4, i)
			g.emit(asm.Add.Imm(asm.R4, 1))
			g.st(i, asm.R4)
			g.emit(asm.Mul.Reg(asm.R4, asm.R1))
			g.emit(asm.Add.Reg(asm.R3, asm.R4))
			g.st(first, asm.R3)
			g.emit(asm.Ja.Label(loop))
			g.e.label(out)
		}
		g.forget(asm.R0, first)
		if contains {
			// 1 unless it is 0.
			g.emit(asm.Neg.Imm(asm.R0, 0))
			g.emit(asm.RSh.Imm(asm.R0, 63))
		} else {
			g.emit(asm.Sub.Imm(asm.R0, 1))
		}
		g.set(v, asm.R0)
	}
}

// slicesEqual compiles slices.Equal(a, b): the same length and the same
// elements. The elements that differ leave a bit behind.
func slicesEqual(g *fgen, v *ssa.Call, args []ssa.Value) {
	a, b := args[0], args[1]
	es, _, ok := g.intSlice("slices.Equal", a)
	if _, _, ok2 := g.intSlice("slices.Equal", b); !ok || !ok2 {
		return
	}
	switch {
	case nilSlice(a) && nilSlice(b):
		g.emit(asm.Mov.Imm(asm.R0, 1))
		g.set(v, asm.R0)
		return
	case nilSlice(a) || nilSlice(b):
		// Equal to a slice with nothing in it.
		other := a
		if nilSlice(a) {
			other = b
		}
		g.lenInto(other)
		g.isZero()
		g.forgetBool()
		g.set(v, asm.R0)
		return
	}
	n, i, acc, res := g.temp(8), g.temp(8), g.temp(8), g.temp(8)
	loop, out, done := g.e.newLabel(g.name), g.e.newLabel(g.name), g.e.newLabel(g.name)
	g.emit(storeImm(res.off, 0))
	g.lenInto(a)
	g.st(n, asm.R0)
	g.lenInto(b)
	g.ld(asm.R1, n)
	g.emit(asm.JNE.Reg(asm.R0, asm.R1, done))
	g.emit(storeImm(acc.off, 0))
	g.emit(storeImm(i.off, 0))
	g.e.label(loop)
	g.ld(asm.R4, i)
	g.bound(asm.R1, n)
	g.emit(asm.JGE.Reg(asm.R4, asm.R1, out))
	g.quietly(out, func() {
		g.elemPtr(a, es)
		g.emit(asm.LoadMem(asm.R1, asm.R0, 0, asmSize(es)))
		g.ld(asm.R4, i)
		g.elemPtr(b, es)
		g.emit(asm.LoadMem(asm.R2, asm.R0, 0, asmSize(es)))
	})
	g.emit(asm.Xor.Reg(asm.R1, asm.R2))
	g.ld(asm.R2, acc)
	g.emit(asm.Or.Reg(asm.R2, asm.R1))
	g.st(acc, asm.R2)
	g.ld(asm.R4, i)
	g.emit(asm.Add.Imm(asm.R4, 1))
	g.st(i, asm.R4)
	g.emit(asm.Ja.Label(loop))
	g.e.label(out)
	g.ld(asm.R1, acc)
	g.differ()
	g.emit(asm.Xor.Imm(asm.R1, 1))
	g.st(res, asm.R1)
	g.e.label(done)
	g.ld(asm.R0, res)
	g.forgetBool()
	g.set(v, asm.R0)
}

// slicesReverse compiles slices.Reverse(s): the elements change places, the
// first with the last and so on up to the middle.
func slicesReverse(g *fgen, v *ssa.Call, args []ssa.Value) {
	s := args[0]
	es, _, ok := g.intSlice("slices.Reverse", s)
	if !ok || nilSlice(s) {
		return
	}
	n, half, i := g.temp(8), g.temp(8), g.temp(8)
	g.lenInto(s)
	g.st(n, asm.R0)
	g.emit(asm.RSh.Imm(asm.R0, 1))
	g.st(half, asm.R0)
	g.emit(storeImm(i.off, 0))
	loop, out := g.e.newLabel(g.name), g.e.newLabel(g.name)
	g.e.label(loop)
	g.ld(asm.R4, i)
	g.bound(asm.R1, half)
	g.emit(asm.JGE.Reg(asm.R4, asm.R1, out))
	g.quietly(out, func() {
		g.elemPtr(s, es)
		g.emit(asm.LoadMem(asm.R1, asm.R0, 0, asmSize(es)))
		// The one it changes places with: n - 1 - i.
		g.ld(asm.R4, n)
		g.emit(asm.Sub.Imm(asm.R4, 1))
		g.ld(asm.R3, i)
		g.emit(asm.Sub.Reg(asm.R4, asm.R3))
		g.elemPtr(s, es)
		g.emit(asm.LoadMem(asm.R2, asm.R0, 0, asmSize(es)))
		g.emit(asm.StoreMem(asm.R0, 0, asm.R1, asmSize(es)))
		g.ld(asm.R4, i)
		g.elemPtr(s, es)
		g.emit(asm.StoreMem(asm.R0, 0, asm.R2, asmSize(es)))
	})
	g.ld(asm.R4, i)
	g.emit(asm.Add.Imm(asm.R4, 1))
	g.st(i, asm.R4)
	g.emit(asm.Ja.Label(loop))
	g.e.label(out)
}

// less leaves 1 in R3 if the number in a is below the one in b, and 0 if
// not. Both are as wide as the register (see norm). It uses R0, R4 and R5,
// and leaves a and b as they are.
func (g *fgen) less(a, b asm.Register, es int64, signed bool) {
	if es < 8 {
		// The difference fits: below zero is a below b.
		g.emit(asm.Mov.Reg(asm.R3, a))
		g.emit(asm.Sub.Reg(asm.R3, b))
		g.emit(asm.RSh.Imm(asm.R3, 63))
		return
	}
	// The borrow out of a - b: (^a & b) | (^(a ^ b) & (a - b)). With the
	// top bits turned over it is the same question for signed numbers.
	g.emit(asm.Mov.Reg(asm.R3, a))
	g.emit(asm.Mov.Reg(asm.R4, b))
	if signed {
		g.emit(asm.LoadImm(asm.R5, -1<<63, asm.DWord))
		g.emit(asm.Xor.Reg(asm.R3, asm.R5))
		g.emit(asm.Xor.Reg(asm.R4, asm.R5))
	}
	g.emit(asm.Mov.Reg(asm.R5, asm.R3))
	g.emit(asm.Xor.Reg(asm.R5, asm.R4))
	g.emit(asm.Xor.Imm(asm.R5, -1)) // ^(a ^ b)
	g.emit(asm.Mov.Reg(asm.R0, asm.R3))
	g.emit(asm.Sub.Reg(asm.R0, asm.R4)) // a - b
	g.emit(asm.And.Reg(asm.R5, asm.R0))
	g.emit(asm.Xor.Imm(asm.R3, -1))
	g.emit(asm.And.Reg(asm.R3, asm.R4)) // ^a & b
	g.emit(asm.Or.Reg(asm.R3, asm.R5))
	g.emit(asm.RSh.Imm(asm.R3, 63))
}

// slicesMinMax compiles slices.Min(s) and slices.Max(s). Of an empty slice
// they panic, as in Go: reading the first element does that.
func slicesMinMax(fn string, max bool) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		s := args[0]
		es, signed, ok := g.intSlice(fn, s)
		if !ok {
			return
		}
		if nilSlice(s) {
			g.emit(asm.Ja.Label(g.panicLabel()))
			return
		}
		elem := elemOf(s.Type())
		n, i, best := g.temp(8), g.temp(8), g.temp(8)
		g.lenInto(s)
		g.st(n, asm.R0)
		g.emit(asm.Mov.Imm(asm.R4, 0))
		g.elemPtr(s, es)
		g.emit(asm.LoadMem(asm.R1, asm.R0, 0, asmSize(es)))
		g.norm(asm.R1, elem)
		g.st(best, asm.R1)
		g.emit(storeImm(i.off, 1))
		loop, out := g.e.newLabel(g.name), g.e.newLabel(g.name)
		g.e.label(loop)
		g.ld(asm.R4, i)
		g.bound(asm.R1, n)
		g.emit(asm.JGE.Reg(asm.R4, asm.R1, out))
		g.quietly(out, func() { g.elemPtr(s, es) })
		g.emit(asm.LoadMem(asm.R1, asm.R0, 0, asmSize(es)))
		g.norm(asm.R1, elem)
		g.ld(asm.R2, best)
		if max {
			g.less(asm.R2, asm.R1, es, signed)
		} else {
			g.less(asm.R1, asm.R2, es, signed)
		}
		// best ^= (best ^ this) & -better
		g.emit(asm.Neg.Imm(asm.R3, 0))
		g.emit(asm.Xor.Reg(asm.R1, asm.R2))
		g.emit(asm.And.Reg(asm.R1, asm.R3))
		g.emit(asm.Xor.Reg(asm.R2, asm.R1))
		g.st(best, asm.R2)
		g.ld(asm.R4, i)
		g.emit(asm.Add.Imm(asm.R4, 1))
		g.st(i, asm.R4)
		g.emit(asm.Ja.Label(loop))
		g.e.label(out)
		g.ld(asm.R0, best)
		g.set(v, asm.R0)
	}
}

func init() {
	intrinsics["slices.Index"] = slicesIndex("slices.Index", false)
	intrinsics["slices.Contains"] = slicesIndex("slices.Contains", true)
	intrinsics["slices.Equal"] = slicesEqual
	intrinsics["slices.Reverse"] = slicesReverse
	intrinsics["slices.Min"] = slicesMinMax("slices.Min", false)
	intrinsics["slices.Max"] = slicesMinMax("slices.Max", true)
}
