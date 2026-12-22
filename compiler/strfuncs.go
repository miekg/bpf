package compiler

import (
	"github.com/cilium/ebpf/asm"
	"golang.org/x/tools/go/ssa"
)

// More of strings and bytes: searching, comparing, trimming and cutting.
// None of these makes a new string, so all of them fit BPF: a result is a
// number, or a part of an argument.
//
// The loops here are ordinary loops, which the verifier follows round by
// round. Three things keep that affordable.
//
//   - They count up from zero. A counter the verifier knows exactly is what
//     ends the loop for it: the bounds check of the element fails once the
//     counter reaches the size of the array. A loop that counts down from a
//     length it does not know never ends for the verifier, so what Go does
//     from the end of a string (LastIndexByte, the right side of TrimSpace)
//     is done here in one pass from the start.
//   - Such a pass does not branch on what it reads: a branch per byte gives
//     the verifier two ways on for every round, and it follows all of them.
//     What is remembered is updated with arithmetic instead.
//   - What comes out of a loop is something the verifier knows exactly, a
//     different thing for each way out, and it would check what follows
//     once for each. So every result goes through forget, which leaves a
//     number the verifier knows nothing about, the same on every path: an
//     index and "not found", true and false, the part before and the part
//     after all continue as one.

func (g *fgen) ld(r asm.Register, l loc) { g.emit(asm.LoadMem(r, asm.R10, l.off, asm.DWord)) }
func (g *fgen) st(l loc, r asm.Register) { g.emit(asm.StoreMem(asm.R10, l.off, r, asm.DWord)) }

// bound loads the frame slot l into r to compare a loop counter with. As
// with the length of a slice (see third), the verifier must not carry what
// the comparison says back to the slot, and to the lengths it was computed
// from: they would be a different range of numbers for every way out of
// the loop, and what follows would be checked once for each. In a loop
// inside a loop that is all of the outer one.
func (g *fgen) bound(r asm.Register, l loc) {
	g.ld(r, l)
	g.emit(asm.LSh.Imm(r, 0))
}

// forget leaves the number in the frame slot l in r, as a number the
// verifier knows nothing about: it is read back as part of a word on the
// stack (see indexByte). The number must fit 32 bits. The slot itself is
// what it is read back from, and does not hold the number afterwards.
func (g *fgen) forget(r asm.Register, l loc) {
	g.ld(r, l)
	g.emit(asm.StoreMem(asm.R10, l.off+4, r, asm.Word))
	g.emit(asm.LoadMem(r, asm.R10, l.off+4, asm.Word))
}

// forgetBool makes R0, which is 0 or 1, a 0 or 1 the verifier does not know.
func (g *fgen) forgetBool() {
	t := g.temp(8)
	g.emit(asm.StoreMem(asm.R10, t.off+4, asm.R0, asm.Word))
	g.emit(asm.LoadMem(asm.R0, asm.R10, t.off+4, asm.Word))
	g.emit(asm.And.Imm(asm.R0, 1))
}

// bytesOnly reports, as an error, an argument that is not a string or a
// slice of bytes.
func (g *fgen) bytesOnly(what string, args ...ssa.Value) bool {
	for _, a := range args {
		if g.kindOf(a.Type()) != kSlice || g.memSize(elemOf(a.Type())) != 1 {
			g.errorf("only strings and slices of bytes can be %s in BPF", what)
			return false
		}
	}
	return true
}

// lenOf computes len(x) into R0, without reading x if it is a constant. It
// may clobber R1.
func (g *fgen) lenOf(x ssa.Value) {
	if s, ok := strConst(x); ok {
		g.emit(asm.Mov.Imm(asm.R0, int32(len(s))))
		return
	}
	g.lenInto(x)
}

// isZero turns R0 into 1 if it is 0 and into 0 otherwise.
func (g *fgen) isZero() {
	yes := g.e.newLabel(g.name)
	g.emit(asm.Mov.Reg(asm.R1, asm.R0))
	g.emit(asm.Mov.Imm(asm.R0, 1))
	g.emit(asm.JEq.Imm(asm.R1, 0, yes))
	g.emit(asm.Mov.Imm(asm.R0, 0))
	g.e.label(yes)
}

// index leaves in R0 the index of the first sub in s, or -1.
func (g *fgen) index(s, sub ssa.Value) {
	c, isConst := strConst(sub)
	switch {
	case nilSlice(sub):
		g.emit(asm.Mov.Imm(asm.R0, 0))
		return
	case nilSlice(s):
		// Only the empty string is in the empty string.
		if isConst {
			g.emit(asm.Mov.Imm(asm.R0, -1))
			return
		}
		g.lenInto(sub)
		none := g.e.newLabel(g.name)
		g.emit(asm.JEq.Imm(asm.R0, 0, none))
		g.emit(asm.Mov.Imm(asm.R0, -1))
		g.e.label(none)
		return
	}
	n, i := g.temp(8), g.temp(8)
	var m, j loc
	outer, next, found, missing, done := g.e.newLabel(g.name), g.e.newLabel(g.name), g.e.newLabel(g.name), g.e.newLabel(g.name), g.e.newLabel(g.name)

	// n is the last place sub can start at.
	if isConst {
		g.lenInto(s)
		g.emit(asm.JLT.Imm(asm.R0, int32(len(c)), missing))
		g.emit(asm.Sub.Imm(asm.R0, int32(len(c))))
	} else {
		m, j = g.temp(8), g.temp(8)
		g.lenInto(sub)
		g.st(m, asm.R0)
		g.lenInto(s)
		g.ld(asm.R1, m)
		g.emit(asm.JLT.Reg(asm.R0, asm.R1, missing))
		g.emit(asm.Sub.Reg(asm.R0, asm.R1))
	}
	g.st(n, asm.R0)
	g.emit(storeImm(i.off, 0))
	g.e.label(outer)
	g.ld(asm.R1, i)
	g.bound(asm.R2, n)
	g.emit(asm.JGT.Reg(asm.R1, asm.R2, missing))
	if isConst {
		// The bytes of a constant are compared one by one, without a
		// loop and without reading the constant.
		for k := range len(c) {
			g.quietly(missing, func() {
				g.ld(asm.R4, i)
				if k > 0 {
					g.emit(asm.Add.Imm(asm.R4, int32(k)))
				}
				g.elemPtr(s, 1)
			})
			g.emit(asm.LoadMem(asm.R1, asm.R0, 0, asm.Byte))
			g.emit(asm.JNE.Imm(asm.R1, int32(c[k]), next))
		}
		g.emit(asm.Ja.Label(found))
	} else {
		inner := g.e.newLabel(g.name)
		g.emit(storeImm(j.off, 0))
		g.e.label(inner)
		g.ld(asm.R3, j)
		g.bound(asm.R1, m)
		g.emit(asm.JGE.Reg(asm.R3, asm.R1, found))
		g.quietly(missing, func() {
			g.ld(asm.R4, i)
			g.emit(asm.Add.Reg(asm.R4, asm.R3))
			g.elemPtr(s, 1)
			g.emit(asm.LoadMem(asm.R1, asm.R0, 0, asm.Byte))
			g.ld(asm.R4, j)
			g.elemPtr(sub, 1)
			g.emit(asm.LoadMem(asm.R2, asm.R0, 0, asm.Byte))
		})
		g.emit(asm.JNE.Reg(asm.R1, asm.R2, next))
		g.ld(asm.R3, j)
		g.emit(asm.Add.Imm(asm.R3, 1))
		g.st(j, asm.R3)
		g.emit(asm.Ja.Label(inner))
	}
	g.e.label(next)
	g.ld(asm.R1, i)
	g.emit(asm.Add.Imm(asm.R1, 1))
	g.st(i, asm.R1)
	g.emit(asm.Ja.Label(outer))
	// One more than the index, so that there is a number for "not found"
	// that fits forget.
	g.e.label(missing)
	g.emit(storeImm(i.off, 0))
	g.emit(asm.Ja.Label(done))
	g.e.label(found)
	g.ld(asm.R1, i)
	g.emit(asm.Add.Imm(asm.R1, 1))
	g.st(i, asm.R1)
	g.e.label(done)
	g.forget(asm.R0, i)
	g.emit(asm.Sub.Imm(asm.R0, 1))
}

// lastIndexByte leaves in R0 the index of the last byte of s that is cv, or
// -1. It goes through all of s from the start, keeping the place of the
// last one it saw.
func (g *fgen) lastIndexByte(s, cv ssa.Value) {
	if nilSlice(s) {
		g.emit(asm.Mov.Imm(asm.R0, -1))
		return
	}
	n, i, last, want := g.temp(8), g.temp(8), g.temp(8), g.temp(8)
	c, isConst := g.imm(cv)
	if !isConst {
		g.reg(cv, asm.R1)
		g.emit(asm.And.Imm(asm.R1, 0xff))
		g.st(want, asm.R1)
	}
	g.lenInto(s)
	g.st(n, asm.R0)
	g.emit(storeImm(i.off, 0))
	g.emit(storeImm(last.off, 0)) // one more than the index: 0 is none
	loop, out := g.e.newLabel(g.name), g.e.newLabel(g.name)
	g.e.label(loop)
	g.ld(asm.R4, i)
	g.bound(asm.R1, n)
	g.emit(asm.JGE.Reg(asm.R4, asm.R1, out))
	g.quietly(out, func() { g.elemPtr(s, 1) })
	g.emit(asm.LoadMem(asm.R1, asm.R0, 0, asm.Byte))
	// R1 = 1 if this is the byte: of the numbers a byte can be, only 0
	// is below zero with one taken off.
	if isConst {
		g.emit(asm.Xor.Imm(asm.R1, c&0xff))
	} else {
		g.ld(asm.R2, want)
		g.emit(asm.Xor.Reg(asm.R1, asm.R2))
	}
	g.emit(asm.Sub.Imm(asm.R1, 1))
	g.emit(asm.RSh.Imm(asm.R1, 63))
	// last += R1 * (i + 1 - last)
	g.ld(asm.R2, i)
	g.emit(asm.Add.Imm(asm.R2, 1))
	g.st(i, asm.R2)
	g.ld(asm.R3, last)
	g.emit(asm.Sub.Reg(asm.R2, asm.R3))
	g.emit(asm.Mul.Reg(asm.R2, asm.R1))
	g.emit(asm.Add.Reg(asm.R3, asm.R2))
	g.st(last, asm.R3)
	g.emit(asm.Ja.Label(loop))
	g.e.label(out)
	g.forget(asm.R0, last)
	g.emit(asm.Sub.Imm(asm.R0, 1))
}

// bytesCompare leaves -1, 0 or 1 in R0: how a sorts against b.
func (g *fgen) bytesCompare(a, b ssa.Value) {
	done := g.e.newLabel(g.name)
	order := func(less, more int32) {
		// R0 = 0 if R1 == R2, less if R1 < R2, more otherwise.
		g.emit(asm.Mov.Imm(asm.R0, 0))
		g.emit(asm.JEq.Reg(asm.R1, asm.R2, done))
		g.emit(asm.Mov.Imm(asm.R0, less))
		g.emit(asm.JLT.Reg(asm.R1, asm.R2, done))
		g.emit(asm.Mov.Imm(asm.R0, more))
	}
	switch {
	case nilSlice(a) && nilSlice(b):
		g.emit(asm.Mov.Imm(asm.R0, 0))
		return
	case nilSlice(a) || nilSlice(b):
		// The empty string sorts before every other.
		other, sign := b, int32(-1)
		if nilSlice(b) {
			other, sign = a, 1
		}
		g.lenInto(other)
		g.emit(asm.Mov.Reg(asm.R1, asm.R0))
		g.emit(asm.Mov.Imm(asm.R2, 0))
		order(sign, sign)
		g.e.label(done)
		return
	}
	la, lb, n, i := g.temp(8), g.temp(8), g.temp(8), g.temp(8)
	g.lenInto(a)
	g.st(la, asm.R0)
	g.lenInto(b)
	g.st(lb, asm.R0)
	g.ld(asm.R1, la)
	shorter := g.e.newLabel(g.name)
	g.emit(asm.JLE.Reg(asm.R0, asm.R1, shorter))
	g.emit(asm.Mov.Reg(asm.R0, asm.R1))
	g.e.label(shorter)
	g.st(n, asm.R0)
	g.emit(storeImm(i.off, 0))
	loop, differ, same := g.e.newLabel(g.name), g.e.newLabel(g.name), g.e.newLabel(g.name)
	g.e.label(loop)
	g.ld(asm.R4, i)
	g.bound(asm.R1, n)
	g.emit(asm.JGE.Reg(asm.R4, asm.R1, same))
	g.quietly(same, func() {
		g.elemPtr(a, 1)
		g.emit(asm.LoadMem(asm.R1, asm.R0, 0, asm.Byte))
		g.ld(asm.R4, i)
		g.elemPtr(b, 1)
		g.emit(asm.LoadMem(asm.R2, asm.R0, 0, asm.Byte))
	})
	g.emit(asm.JNE.Reg(asm.R1, asm.R2, differ))
	g.ld(asm.R4, i)
	g.emit(asm.Add.Imm(asm.R4, 1))
	g.st(i, asm.R4)
	g.emit(asm.Ja.Label(loop))
	g.e.label(same)
	// One is the start of the other: the shorter one sorts first.
	g.ld(asm.R1, la)
	g.ld(asm.R2, lb)
	g.e.label(differ)
	order(-1, 1)
	g.e.label(done)
	// The three answers as one: forget takes numbers from 0.
	g.emit(asm.Add.Imm(asm.R0, 1))
	g.st(i, asm.R0)
	g.forget(asm.R0, i)
	g.emit(asm.Sub.Imm(asm.R0, 1))
}

// equalFold leaves 1 in R0 if a and b are the same but for the case of
// the letters a to z, and 0 if not. Go folds the letters of every alphabet;
// here bytes that are not ASCII letters have to be the same.
func (g *fgen) equalFold(a, b ssa.Value) {
	if nilSlice(a) || nilSlice(b) {
		other := b
		if nilSlice(b) {
			other = a
		}
		g.lenInto(other)
		g.isZero()
		return
	}
	n, i := g.temp(8), g.temp(8)
	loop, next, eq, ne, done := g.e.newLabel(g.name), g.e.newLabel(g.name), g.e.newLabel(g.name), g.e.newLabel(g.name), g.e.newLabel(g.name)
	g.lenInto(b)
	g.st(n, asm.R0)
	g.lenInto(a)
	g.ld(asm.R2, n)
	g.emit(asm.JNE.Reg(asm.R0, asm.R2, ne))
	g.emit(storeImm(i.off, 0))
	g.e.label(loop)
	g.ld(asm.R4, i)
	g.bound(asm.R1, n)
	g.emit(asm.JGE.Reg(asm.R4, asm.R1, eq))
	g.quietly(ne, func() {
		g.elemPtr(a, 1)
		g.emit(asm.LoadMem(asm.R1, asm.R0, 0, asm.Byte))
		g.ld(asm.R4, i)
		g.elemPtr(b, 1)
		g.emit(asm.LoadMem(asm.R2, asm.R0, 0, asm.Byte))
	})
	g.emit(asm.JEq.Reg(asm.R1, asm.R2, next))
	// Upper and lower case differ in one bit.
	g.emit(asm.Or.Imm(asm.R1, 0x20))
	g.emit(asm.Or.Imm(asm.R2, 0x20))
	g.emit(asm.JNE.Reg(asm.R1, asm.R2, ne))
	g.emit(asm.JLT.Imm(asm.R1, 'a', ne))
	g.emit(asm.JGT.Imm(asm.R1, 'z', ne))
	g.e.label(next)
	g.ld(asm.R4, i)
	g.emit(asm.Add.Imm(asm.R4, 1))
	g.st(i, asm.R4)
	g.emit(asm.Ja.Label(loop))
	g.e.label(eq)
	g.emit(asm.Mov.Imm(asm.R0, 1))
	g.emit(asm.Ja.Label(done))
	g.e.label(ne)
	g.emit(asm.Mov.Imm(asm.R0, 0))
	g.e.label(done)
	g.forgetBool()
}

// part makes the slice at dst the part [lo, hi) of the slice or string s,
// where lo and hi are frame slots that hold indexes into s with lo <= hi <=
// len(s). The verifier cannot know that they are, so they are also made to
// be, in a way it can follow: from numbers it knows nothing about, held to
// the length of s. What it then knows about the part is the same wherever
// lo and hi came from.
//
// Without lo the part starts where s does. That is worth saying for the
// packet: the pointer stays the one the verifier already knows the reach
// of, where one that has moved has to earn that again, an access at a time.
func (g *fgen) part(dst loc, s ssa.Value, lo *loc, hi loc) {
	src := g.loc(s)
	// atMost holds r to limit. The code for a number that is too large is
	// put after the rest: the verifier goes straight on first, and what it
	// finds there, any number up to the limit, then covers the limit
	// itself as well.
	var late []func()
	hold := func(r, limit asm.Register, empty bool) {
		fix, back := g.e.newLabel(g.name), g.e.newLabel(g.name)
		g.emit(asm.JGT.Reg(r, limit, fix))
		g.e.label(back)
		late = append(late, func() {
			g.e.label(fix)
			if empty {
				g.emit(asm.Mov.Imm(r, 0))
			} else {
				g.emit(asm.Mov.Reg(r, limit))
				g.emit(asm.LSh.Imm(r, 0)) // a number of its own, see third
			}
			g.emit(asm.Ja.Label(back))
		})
	}
	atMost := func(r, limit asm.Register) { hold(r, limit, false) }
	finish := func() {
		end := g.e.newLabel(g.name)
		g.emit(asm.Ja.Label(end))
		for _, f := range late {
			f()
		}
		g.e.label(end)
	}
	if g.sk(s).packet() {
		// A pointer further into the packet, and a length of its own.
		g.third(asm.R5, src)
		g.forget(asm.R3, hi)
		atMost(asm.R3, asm.R5)
		g.emit(asm.LoadMem(asm.R2, asm.R10, src.off, asm.DWord))
		if lo != nil {
			g.forget(asm.R1, *lo)
			atMost(asm.R1, asm.R5)
			g.emit(asm.Add.Reg(asm.R2, asm.R1))
			g.emit(asm.Sub.Reg(asm.R3, asm.R1))
			hold(asm.R3, asm.R5, true) // hi before lo: nothing
		}
		g.emit(asm.LoadMem(asm.R1, asm.R10, src.off+8, asm.DWord))
		g.emit(asm.StoreMem(asm.R10, dst.off, asm.R2, asm.DWord))
		g.emit(asm.StoreMem(asm.R10, dst.off+8, asm.R1, asm.DWord))
		g.emit(asm.StoreMem(asm.R10, dst.off+16, asm.R3, asm.DWord))
		finish()
		return
	}
	// The same array, a narrower range.
	g.emit(asm.LoadMem(asm.R2, asm.R10, src.off+8, asm.DWord))
	g.third(asm.R3, src)
	g.forget(asm.R0, hi)
	g.emit(asm.Add.Reg(asm.R0, asm.R2))
	atMost(asm.R0, asm.R3)
	if lo != nil {
		g.forget(asm.R1, *lo)
		g.emit(asm.Add.Reg(asm.R1, asm.R2))
		atMost(asm.R1, asm.R0)
	} else {
		g.emit(asm.Mov.Reg(asm.R1, asm.R2))
	}
	g.emit(asm.LoadMem(asm.R4, asm.R10, src.off, asm.DWord))
	g.emit(asm.StoreMem(asm.R10, dst.off, asm.R4, asm.DWord))
	g.emit(asm.StoreMem(asm.R10, dst.off+8, asm.R1, asm.DWord))
	g.emit(asm.StoreMem(asm.R10, dst.off+16, asm.R0, asm.DWord))
	finish()
}

// trimAffix compiles strings.TrimPrefix(s, p) and strings.TrimSuffix(s, p):
// s without p at its start or end, or all of s.
func trimAffix(mode int) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		s, p, dst := args[0], args[1], g.loc(v)
		if !g.bytesOnly("trimmed", s, p) || g.stackSlice(s) {
			return
		}
		if nilSlice(s) {
			g.zero(dst)
			return
		}
		lo, hi, cut := g.temp(8), g.temp(8), g.temp(8)
		// The number of bytes to take off: the length of p, or nothing.
		g.bytesEqual(s, p, mode)
		g.forgetBool()
		g.st(cut, asm.R0)
		g.lenOf(p)
		g.ld(asm.R1, cut)
		g.emit(asm.Mul.Reg(asm.R0, asm.R1))
		g.st(cut, asm.R0)
		g.lenInto(s)
		g.ld(asm.R1, cut)
		if mode == eqPrefix {
			g.st(hi, asm.R0)
			g.st(lo, asm.R1)
			g.part(dst, s, &lo, hi)
			return
		}
		g.emit(asm.Sub.Reg(asm.R0, asm.R1))
		g.st(hi, asm.R0)
		g.part(dst, s, nil, hi)
	}
}

// trimSpace compiles strings.TrimSpace(s): s without the white space at its
// start and end. White space is what it is in ASCII: space, tab, newline,
// vertical tab, form feed and carriage return. Go also knows the spaces of
// Unicode.
//
// One pass finds both ends: lo counts the white space before the first
// other byte, hi is one past the last other byte.
func trimSpace(g *fgen, v *ssa.Call, args []ssa.Value) {
	g.trim(v, args[0], true, true, func() {
		// R2 = 1 for a space...
		g.emit(asm.Mov.Reg(asm.R2, asm.R1))
		g.emit(asm.Xor.Imm(asm.R2, ' '))
		g.emit(asm.Sub.Imm(asm.R2, 1))
		g.emit(asm.RSh.Imm(asm.R2, 63))
		// ...and for '\t' to '\r': neither c-'\t' nor '\r'-c is below zero.
		g.emit(asm.Mov.Reg(asm.R3, asm.R1))
		g.emit(asm.Sub.Imm(asm.R3, '\t'))
		g.emit(asm.Mov.Imm(asm.R4, '\r'))
		g.emit(asm.Sub.Reg(asm.R4, asm.R1))
		g.emit(asm.Or.Reg(asm.R3, asm.R4))
		g.emit(asm.RSh.Imm(asm.R3, 63))
		g.emit(asm.Xor.Imm(asm.R3, 1))
		g.emit(asm.Or.Reg(asm.R2, asm.R3))
	})
}

// trim makes the value of v the part of s that is left when the bytes that
// goes says to take off are taken off its start (left), its end (right) or
// both. goes is called with a byte in R1 and leaves 1 in R2 if it goes and 0
// if it stays; it may use R3 and R4.
func (g *fgen) trim(v *ssa.Call, s ssa.Value, left, right bool, goes func()) {
	dst := g.loc(v)
	if !g.bytesOnly("trimmed", s) || g.stackSlice(s) {
		return
	}
	if nilSlice(s) {
		g.zero(dst)
		return
	}
	n, i, lead, lo, hi := g.temp(8), g.temp(8), g.temp(8), g.temp(8), g.temp(8)
	g.lenInto(s)
	g.st(n, asm.R0)
	g.emit(storeImm(i.off, 0))
	g.emit(storeImm(lead.off, 1)) // nothing but what goes so far
	g.emit(storeImm(lo.off, 0))
	g.emit(storeImm(hi.off, 0))
	loop, out := g.e.newLabel(g.name), g.e.newLabel(g.name)
	g.e.label(loop)
	g.ld(asm.R4, i)
	g.bound(asm.R1, n)
	g.emit(asm.JGE.Reg(asm.R4, asm.R1, out))
	g.quietly(out, func() { g.elemPtr(s, 1) })
	g.emit(asm.LoadMem(asm.R1, asm.R0, 0, asm.Byte))
	goes()
	// lead &= goes; lo += lead
	g.ld(asm.R3, lead)
	g.emit(asm.And.Reg(asm.R3, asm.R2))
	g.st(lead, asm.R3)
	g.ld(asm.R4, lo)
	g.emit(asm.Add.Reg(asm.R4, asm.R3))
	g.st(lo, asm.R4)
	// hi += !goes * (i + 1 - hi)
	g.emit(asm.Xor.Imm(asm.R2, 1))
	g.ld(asm.R3, i)
	g.emit(asm.Add.Imm(asm.R3, 1))
	g.st(i, asm.R3)
	g.ld(asm.R4, hi)
	g.emit(asm.Sub.Reg(asm.R3, asm.R4))
	g.emit(asm.Mul.Reg(asm.R3, asm.R2))
	g.emit(asm.Add.Reg(asm.R4, asm.R3))
	g.st(hi, asm.R4)
	g.emit(asm.Ja.Label(loop))
	g.e.label(out)
	switch {
	case left && right:
		// Nothing but what goes leaves hi at 0 and lo at the length:
		// the empty string at the end, with hi there as well.
		g.ld(asm.R1, lead)
		g.ld(asm.R2, n)
		g.emit(asm.Mul.Reg(asm.R1, asm.R2))
		g.ld(asm.R4, hi)
		g.emit(asm.Add.Reg(asm.R4, asm.R1))
		g.st(hi, asm.R4)
	case left:
		g.ld(asm.R4, n) // up to the end
		g.st(hi, asm.R4)
	default:
		g.emit(storeImm(lo.off, 0)) // from the start
	}
	g.part(dst, s, &lo, hi)
}

// cut compiles before, after, found := strings.Cut(s, sep): s on both sides
// of the first sep, or all of s and nothing.
func cut(g *fgen, v *ssa.Call, args []ssa.Value) {
	s, sep, dst := args[0], args[1], g.loc(v)
	if !g.bytesOnly("cut", s, sep) || g.stackSlice(s) {
		return
	}
	before := loc{off: dst.off, size: 8 * sliceWords}
	after := loc{off: dst.off + 8*sliceWords, size: 8 * sliceWords}
	found := dst.off + 2*8*sliceWords
	if nilSlice(s) {
		// Only the empty string is in the empty string.
		g.zero(before)
		g.zero(after)
		g.lenOf(sep)
		g.isZero()
		g.emit(asm.StoreMem(asm.R10, found, asm.R0, asm.DWord))
		return
	}
	at, rest, end := g.temp(8), g.temp(8), g.temp(8)
	missing, join := g.e.newLabel(g.name), g.e.newLabel(g.name)
	g.index(s, sep)
	g.st(at, asm.R0)
	g.lenInto(s)
	g.st(end, asm.R0)
	g.ld(asm.R2, at)
	g.emit(asm.JEq.Imm(asm.R2, -1, missing))
	g.lenOf(sep)
	g.ld(asm.R2, at)
	g.emit(asm.Add.Reg(asm.R0, asm.R2))
	g.st(rest, asm.R0)
	g.emit(asm.Mov.Imm(asm.R0, 1))
	g.emit(asm.Ja.Label(join))
	g.e.label(missing)
	g.ld(asm.R0, end)
	g.st(at, asm.R0)
	g.st(rest, asm.R0)
	g.emit(asm.Mov.Imm(asm.R0, 0))
	g.e.label(join)
	g.forgetBool()
	g.emit(asm.StoreMem(asm.R10, found, asm.R0, asm.DWord))
	g.part(before, s, nil, at)
	g.part(after, s, &rest, end)
}

func indexIntrinsic(g *fgen, v *ssa.Call, args []ssa.Value) {
	if !g.bytesOnly("searched", args[0], args[1]) {
		return
	}
	g.index(args[0], args[1])
	g.set(v, asm.R0)
}

func containsIntrinsic(g *fgen, v *ssa.Call, args []ssa.Value) {
	if !g.bytesOnly("searched", args[0], args[1]) {
		return
	}
	g.index(args[0], args[1])
	yes := g.e.newLabel(g.name)
	g.emit(asm.Mov.Reg(asm.R1, asm.R0))
	g.emit(asm.Mov.Imm(asm.R0, 1))
	g.emit(asm.JNE.Imm(asm.R1, -1, yes))
	g.emit(asm.Mov.Imm(asm.R0, 0))
	g.e.label(yes)
	g.forgetBool()
	g.set(v, asm.R0)
}

func lastIndexByteIntrinsic(g *fgen, v *ssa.Call, args []ssa.Value) {
	if !g.bytesOnly("searched", args[0]) {
		return
	}
	g.lastIndexByte(args[0], args[1])
	g.set(v, asm.R0)
}

func compareIntrinsic(g *fgen, v *ssa.Call, args []ssa.Value) {
	if !g.bytesOnly("compared", args[0], args[1]) {
		return
	}
	g.bytesCompare(args[0], args[1])
	g.set(v, asm.R0)
}

func equalFoldIntrinsic(g *fgen, v *ssa.Call, args []ssa.Value) {
	if !g.bytesOnly("compared", args[0], args[1]) {
		return
	}
	g.equalFold(args[0], args[1])
	g.set(v, asm.R0)
}

// partOfArg lists the functions that give back parts of their first
// argument: the results are slices of the kind that argument is, in the
// same array.
var partOfArg = map[string]bool{}

func init() {
	for _, pkg := range []string{"strings.", "bytes."} {
		intrinsics[pkg+"Index"] = indexIntrinsic
		intrinsics[pkg+"Contains"] = containsIntrinsic
		intrinsics[pkg+"LastIndexByte"] = lastIndexByteIntrinsic
		intrinsics[pkg+"Compare"] = compareIntrinsic
		intrinsics[pkg+"EqualFold"] = equalFoldIntrinsic
		intrinsics[pkg+"TrimPrefix"] = trimAffix(eqPrefix)
		intrinsics[pkg+"TrimSuffix"] = trimAffix(eqSuffix)
		intrinsics[pkg+"TrimSpace"] = trimSpace
		intrinsics[pkg+"Cut"] = cut
		for _, fn := range []string{"TrimPrefix", "TrimSuffix", "TrimSpace", "Cut"} {
			partOfArg[pkg+fn] = true
		}
	}
	partOfArg[BPFPkg+".CString"] = true
}
