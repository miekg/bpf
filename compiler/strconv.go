package compiler

import (
	"go/constant"

	"github.com/cilium/ebpf/asm"
	"golang.org/x/tools/go/ssa"
)

// Errors, and package strconv.
//
// An error is a word: nil, or a number. It can be compared, returned and
// passed on. What makes one is errors.New, which gives every place it is
// called a number of its own (ifaces.go), and the functions here, which
// give 1. There is no text in it.

// errorsNew compiles errors.New(text): an error that is not nil, and not any
// other errors.New. See ifaces.go.
func errorsNew(g *fgen, v *ssa.Call, args []ssa.Value) {
	g.emit(asm.Mov.Imm(asm.R0, int32(g.c.errID(v))))
	g.set(v, asm.R0)
}

// parseNumber compiles strconv.ParseUint(s, base, bits), ParseInt and Atoi,
// with the results Go gives: the number and nil, 0 and an error for what is
// not a number, the nearest number that fits and an error for one that does
// not fit.
//
// Go stops at the first character that is wrong and at the first digit that
// is too many. A loop here does not branch on what it reads (see
// strfuncs.go), so it goes through all of s and keeps two flags, each of
// which is only set while the other is not: bad and over.
func parseNumber(fn string, signed bool) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		s, base, bits := args[0], int64(10), int64(64)
		if len(args) == 3 {
			b, ok1 := args[1].(*ssa.Const)
			n, ok2 := args[2].(*ssa.Const)
			if !ok1 || !ok2 || b.Value == nil || n.Value == nil || b.Value.Kind() != constant.Int || n.Value.Kind() != constant.Int {
				g.errorf("%s: the base and the number of bits have to be constants in BPF", fn)
				return
			}
			base, bits = b.Int64(), n.Int64()
			if bits == 0 {
				bits = 64 // an int
			}
			if base < 2 || base > 36 || bits < 1 || bits > 64 {
				g.errorf("%s: the base is 2 to 36 and the number of bits 0 to 64 in BPF; base 0, which takes the base from the text, is not there", fn)
				return
			}
		}
		if !g.bytesOnly("parsed", s) {
			return
		}
		dst := g.loc(v)
		maxVal := ^uint64(0) >> (64 - bits)
		// One more digit does not fit above this.
		cutoff := ^uint64(0)/uint64(base) + 1

		n, i, un, bad, over := g.temp(8), g.temp(8), g.temp(8), g.temp(8), g.temp(8)
		start, neg, dig, live, out := g.temp(8), g.temp(8), g.temp(8), g.temp(8), g.temp(8)
		loop, done := g.e.newLabel(g.name), g.e.newLabel(g.name)
		for _, l := range []loc{un, over, start, neg} {
			g.emit(storeImm(l.off, 0))
		}
		g.emit(storeImm(bad.off, 1)) // until there is a digit to look at
		g.lenOf(s)
		g.st(n, asm.R0)
		if nilSlice(s) {
			g.emit(asm.Ja.Label(done))
		} else {
			g.emit(asm.JEq.Imm(asm.R0, 0, done))
			if signed {
				// A sign in front, and then there has to be more.
				g.quietly(done, func() {
					g.emit(asm.Mov.Imm(asm.R4, 0))
					g.elemPtr(s, 1)
				})
				g.emit(asm.LoadMem(asm.R1, asm.R0, 0, asm.Byte))
				// neg = it is '-'; start = it is '-' or '+'. Numbers, not
				// branches: three ways into the loop would be three
				// times the loop for the verifier.
				g.emit(asm.Mov.Reg(asm.R2, asm.R1))
				g.emit(asm.Xor.Imm(asm.R2, '-'))
				g.emit(asm.Sub.Imm(asm.R2, 1))
				g.emit(asm.RSh.Imm(asm.R2, 63))
				g.st(neg, asm.R2)
				g.emit(asm.Xor.Imm(asm.R1, '+'))
				g.emit(asm.Sub.Imm(asm.R1, 1))
				g.emit(asm.RSh.Imm(asm.R1, 63))
				g.emit(asm.Or.Reg(asm.R1, asm.R2))
				g.st(start, asm.R1)
				g.ld(asm.R1, n)
				g.ld(asm.R2, start)
				g.emit(asm.JLE.Reg(asm.R1, asm.R2, done))
			}
			g.emit(storeImm(bad.off, 0))
			g.emit(storeImm(i.off, 0))
			g.e.label(loop)
			g.ld(asm.R4, i)
			g.bound(asm.R1, n)
			g.emit(asm.JGE.Reg(asm.R4, asm.R1, done))
			g.quietly(done, func() { g.elemPtr(s, 1) })
			g.emit(asm.LoadMem(asm.R1, asm.R0, 0, asm.Byte))

			// What digit it is, in R4, and whether it is one, in R3.
			type group struct{ first, count, value int64 }
			groups := []group{{'0', min(base, 10), 0}}
			if base > 10 {
				groups = append(groups, group{'a', base - 10, 10}, group{'A', base - 10, 10})
			}
			g.emit(asm.Mov.Imm(asm.R4, 0))
			g.emit(asm.Mov.Imm(asm.R3, 0))
			for _, gr := range groups {
				// in = 0 <= c-first < count: the first is not below
				// zero and the second is.
				g.emit(asm.Mov.Reg(asm.R2, asm.R1))
				g.emit(asm.Sub.Imm(asm.R2, int32(gr.first)))
				g.emit(asm.Mov.Reg(asm.R5, asm.R2))
				g.emit(asm.Sub.Imm(asm.R5, int32(gr.count)))
				g.emit(asm.Mov.Reg(asm.R0, asm.R2))
				g.emit(asm.Xor.Imm(asm.R0, -1))
				g.emit(asm.And.Reg(asm.R5, asm.R0))
				g.emit(asm.RSh.Imm(asm.R5, 63))
				g.emit(asm.Add.Imm(asm.R2, int32(gr.value)))
				g.emit(asm.Mul.Reg(asm.R2, asm.R5))
				g.emit(asm.Add.Reg(asm.R4, asm.R2))
				g.emit(asm.Or.Reg(asm.R3, asm.R5))
			}
			g.st(dig, asm.R4)
			// The sign in front is not looked at: counts = i >= start.
			g.ld(asm.R2, i)
			g.ld(asm.R5, start)
			g.emit(asm.Sub.Reg(asm.R2, asm.R5))
			g.emit(asm.RSh.Imm(asm.R2, 63))
			g.emit(asm.Xor.Imm(asm.R2, 1))
			// bad |= counts & !digit & !over
			g.emit(asm.Mov.Reg(asm.R5, asm.R3))
			g.emit(asm.Xor.Imm(asm.R5, 1))
			g.emit(asm.And.Reg(asm.R5, asm.R2))
			g.ld(asm.R0, over)
			g.emit(asm.Xor.Imm(asm.R0, 1))
			g.emit(asm.And.Reg(asm.R5, asm.R0))
			g.ld(asm.R4, bad)
			g.emit(asm.Or.Reg(asm.R4, asm.R5))
			g.st(bad, asm.R4)
			// live = counts & digit & !bad & !over
			g.emit(asm.And.Reg(asm.R3, asm.R2))
			g.emit(asm.Xor.Imm(asm.R4, 1))
			g.emit(asm.And.Reg(asm.R3, asm.R4))
			g.emit(asm.And.Reg(asm.R3, asm.R0))
			g.st(live, asm.R3)
			// Does it still fit? Not if there is no room for a digit, if
			// adding it goes round, or if the sum is above the largest.
			g.ld(asm.R1, un)
			g.movImm(asm.R2, int64(cutoff))
			g.less(asm.R1, asm.R2, 8, false)
			g.emit(asm.Xor.Imm(asm.R3, 1))
			g.st(out, asm.R3)
			g.emit(asm.Mul.Imm(asm.R1, int32(base)))
			g.ld(asm.R2, dig)
			g.emit(asm.Add.Reg(asm.R2, asm.R1)) // the sum
			g.less(asm.R2, asm.R1, 8, false)
			g.ld(asm.R4, out)
			g.emit(asm.Or.Reg(asm.R4, asm.R3))
			g.st(out, asm.R4)
			if bits < 64 {
				g.movImm(asm.R1, int64(maxVal))
				g.less(asm.R1, asm.R2, 8, false)
				g.ld(asm.R4, out)
				g.emit(asm.Or.Reg(asm.R4, asm.R3))
				g.st(out, asm.R4)
			}
			// over |= live & out; un = sum if live & !out
			g.ld(asm.R3, live)
			g.ld(asm.R4, out)
			g.emit(asm.Mov.Reg(asm.R5, asm.R3))
			g.emit(asm.And.Reg(asm.R5, asm.R4))
			g.ld(asm.R0, over)
			g.emit(asm.Or.Reg(asm.R0, asm.R5))
			g.st(over, asm.R0)
			g.emit(asm.Xor.Imm(asm.R4, 1))
			g.emit(asm.And.Reg(asm.R3, asm.R4))
			g.emit(asm.Neg.Imm(asm.R3, 0))
			g.ld(asm.R1, un)
			g.emit(asm.Xor.Reg(asm.R2, asm.R1))
			g.emit(asm.And.Reg(asm.R2, asm.R3))
			g.emit(asm.Xor.Reg(asm.R1, asm.R2))
			g.st(un, asm.R1)
			g.ld(asm.R4, i)
			g.emit(asm.Add.Imm(asm.R4, 1))
			g.st(i, asm.R4)
			g.emit(asm.Ja.Label(loop))
		}
		g.e.label(done)

		// The number in R1, and in R0 what is wrong with it: nothing, 1 for
		// what is not a number, 2 for one that does not fit.
		isBad, end := g.e.newLabel(g.name), g.e.newLabel(g.name)
		g.emit(asm.Mov.Imm(asm.R0, 1))
		g.ld(asm.R2, bad)
		g.emit(asm.JNE.Imm(asm.R2, 0, isBad))
		g.ld(asm.R1, un)
		g.ld(asm.R2, over)
		if !signed {
			g.emit(asm.Mov.Imm(asm.R0, 0))
			g.emit(asm.JEq.Imm(asm.R2, 0, end))
			g.emit(asm.Mov.Imm(asm.R0, 2))
			g.movImm(asm.R1, int64(maxVal))
			g.emit(asm.Ja.Label(end))
		} else {
			// Too many digits is as far from zero as it gets.
			small, minus, tooLow := g.e.newLabel(g.name), g.e.newLabel(g.name), g.e.newLabel(g.name)
			g.emit(asm.JEq.Imm(asm.R2, 0, small))
			g.emit(asm.Mov.Imm(asm.R1, -1))
			g.e.label(small)
			g.movImm(asm.R3, int64(uint64(1)<<(bits-1)))
			g.ld(asm.R2, neg)
			g.emit(asm.JNE.Imm(asm.R2, 0, minus))
			g.emit(asm.Mov.Imm(asm.R0, 0))
			g.emit(asm.JLT.Reg(asm.R1, asm.R3, end))
			g.emit(asm.Mov.Imm(asm.R0, 2))
			g.emit(asm.Mov.Reg(asm.R1, asm.R3))
			g.emit(asm.Sub.Imm(asm.R1, 1))
			g.emit(asm.Ja.Label(end))
			g.e.label(minus)
			g.emit(asm.JGT.Reg(asm.R1, asm.R3, tooLow))
			g.emit(asm.Mov.Imm(asm.R0, 0))
			g.emit(asm.Neg.Imm(asm.R1, 0))
			g.emit(asm.Ja.Label(end))
			g.e.label(tooLow)
			g.emit(asm.Mov.Imm(asm.R0, 2))
			g.emit(asm.Mov.Reg(asm.R1, asm.R3))
			g.emit(asm.Neg.Imm(asm.R1, 0))
			g.emit(asm.Ja.Label(end))
		}
		g.e.label(isBad)
		g.emit(asm.Mov.Imm(asm.R1, 0))
		g.e.label(end)
		g.emit(asm.StoreMem(asm.R10, dst.off, asm.R1, asm.DWord))
		// The error is strconv.ErrSyntax or strconv.ErrRange: in Go one
		// of them wrapped, which is the same to errors.Is.
		t := g.temp(8)
		g.emit(asm.StoreMem(asm.R10, t.off+4, asm.R0, asm.Word))
		g.emit(asm.LoadMem(asm.R0, asm.R10, t.off+4, asm.Word))
		g.emit(asm.And.Imm(asm.R0, 3))
		set, none := g.e.newLabel(g.name), g.e.newLabel(g.name)
		g.emit(asm.JEq.Imm(asm.R0, 0, none))
		g.movImm(asm.R2, g.c.strconvErr("ErrSyntax"))
		g.emit(asm.JEq.Imm(asm.R0, 1, set))
		g.movImm(asm.R2, g.c.strconvErr("ErrRange"))
		g.e.label(set)
		g.emit(asm.Mov.Reg(asm.R0, asm.R2))
		g.e.label(none)
		g.emit(asm.StoreMem(asm.R10, dst.off+8, asm.R0, asm.DWord))
	}
}

// strconvErr gives the number of the error strconv.ErrSyntax or ErrRange.
func (c *compiler) strconvErr(name string) int64 {
	if pkg := c.spkg.Prog.ImportedPackage("strconv"); pkg != nil {
		if id, ok := c.sentinel(pkg.Var(name)); ok {
			return id
		}
	}
	return 1
}

func init() {
	intrinsics["errors.New"] = errorsNew
	intrinsics["strconv.Atoi"] = parseNumber("strconv.Atoi", true)
	intrinsics["strconv.ParseInt"] = parseNumber("strconv.ParseInt", true)
	intrinsics["strconv.ParseUint"] = parseNumber("strconv.ParseUint", false)
}
