package compiler

import (
	"github.com/cilium/ebpf/asm"
	"golang.org/x/tools/go/ssa"
)

// Yet more of strings and bytes: LastIndex, Count, IndexAny, ContainsAny and
// Trim with a set of characters. The loops follow the rules at the top of
// strfuncs.go: they count up, do not branch on what they read, and hand
// their result on through forget.

// asciiSet returns the constant set of characters that IndexAny and the
// Trim functions are called with. The bytes of the set are compiled into
// the instructions, so it has to be a constant; and Go takes a set apart
// into characters where BPF code sees bytes, which is the same thing for
// ASCII only.
func (g *fgen) asciiSet(fn string, v ssa.Value) (string, bool) {
	set, ok := strConst(v)
	if !ok && !nilSlice(v) {
		g.errorf("%s: the set of characters has to be a constant in BPF", fn)
		return "", false
	}
	for i := range len(set) {
		if set[i] >= 0x80 {
			g.errorf("%s: the set of characters has to be ASCII in BPF", fn)
			return "", false
		}
	}
	return set, true
}

// inSet leaves 1 in R2 if the byte in R1 is one of set and 0 if not. It uses
// R3.
func (g *fgen) inSet(set string) {
	g.emit(asm.Mov.Imm(asm.R2, 0))
	for i := range len(set) {
		// Of the numbers a byte can be, only 0 is below zero with one
		// taken off.
		g.emit(asm.Mov.Reg(asm.R3, asm.R1))
		g.emit(asm.Xor.Imm(asm.R3, int32(set[i])))
		g.emit(asm.Sub.Imm(asm.R3, 1))
		g.emit(asm.RSh.Imm(asm.R3, 63))
		g.emit(asm.Or.Reg(asm.R2, asm.R3))
	}
}

// trimSet compiles strings.Trim(s, set), TrimLeft and TrimRight.
func trimSet(fn string, left, right bool) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		set, ok := g.asciiSet(fn, args[1])
		if !ok {
			return
		}
		g.trim(v, args[0], left, right, func() { g.inSet(set) })
	}
}

// indexAny compiles strings.IndexAny(s, set), and ContainsAny if contains
// is set: the place of the first byte of s that is in the set. It goes
// through all of s and keeps the first place it saw.
func indexAny(fn string, contains bool) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		s := args[0]
		set, ok := g.asciiSet(fn, args[1])
		if !ok || !g.bytesOnly("searched", s) {
			return
		}
		first := g.temp(8)
		g.emit(storeImm(first.off, 0)) // one more than the index: 0 is none
		if !nilSlice(s) && set != "" {
			n, i := g.temp(8), g.temp(8)
			g.lenInto(s)
			g.st(n, asm.R0)
			g.emit(storeImm(i.off, 0))
			loop, out := g.e.newLabel(g.name), g.e.newLabel(g.name)
			g.e.label(loop)
			g.ld(asm.R4, i)
			g.bound(asm.R1, n)
			g.emit(asm.JGE.Reg(asm.R4, asm.R1, out))
			g.quietly(out, func() { g.elemPtr(s, 1) })
			g.emit(asm.LoadMem(asm.R1, asm.R0, 0, asm.Byte))
			g.inSet(set)
			// first += in the set * (first == 0) * (i + 1)
			g.ld(asm.R3, first)
			g.emit(asm.Mov.Reg(asm.R4, asm.R3))
			g.emit(asm.Sub.Imm(asm.R4, 1))
			g.emit(asm.RSh.Imm(asm.R4, 63))
			g.emit(asm.And.Reg(asm.R2, asm.R4))
			g.ld(asm.R4, i)
			g.emit(asm.Add.Imm(asm.R4, 1))
			g.st(i, asm.R4)
			g.emit(asm.Mul.Reg(asm.R4, asm.R2))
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

// places is what LastIndex and Count have in common: a walk over every
// place in s where sub can start, with at each of them a number that says
// whether it is there.
//
// It leaves the number of places, len(s)-len(sub)+1, in the slot n, and
// jumps to none without having touched anything if that is not above zero.
// The place is in the slot i, and each is called at every place with 1 in
// R1 if sub is there and 0 if not. each may use R1 to R5, and adds one to i.
//
// sub is not the empty string: a constant is not, and for one that is not a
// constant the caller has looked. The first byte of a place is then a byte
// of s, and the walk checks that it is. That check is what ends the loop
// for the verifier (see the top of strfuncs.go), which knows where i is but
// has been made to forget n and the length of sub.
func (g *fgen) places(s, sub ssa.Value, n, i loc, none string, each func()) {
	c, isConst := strConst(sub)
	var m, j, acc loc
	if isConst {
		g.lenInto(s)
		g.emit(asm.JLT.Imm(asm.R0, int32(len(c)), none))
		g.emit(asm.Sub.Imm(asm.R0, int32(len(c)-1)))
	} else {
		m, j, acc = g.temp(8), g.temp(8), g.temp(8)
		g.lenInto(sub)
		g.st(m, asm.R0)
		g.lenInto(s)
		g.ld(asm.R1, m)
		g.emit(asm.JLT.Reg(asm.R0, asm.R1, none))
		g.emit(asm.Sub.Reg(asm.R0, asm.R1))
		g.emit(asm.Add.Imm(asm.R0, 1))
	}
	g.st(n, asm.R0)
	g.emit(storeImm(i.off, 0))
	loop, out := g.e.newLabel(g.name), g.e.newLabel(g.name)
	g.e.label(loop)
	g.ld(asm.R1, i)
	g.bound(asm.R2, n)
	g.emit(asm.JGE.Reg(asm.R1, asm.R2, out))
	// The bytes that differ leave a bit behind; none does if sub is here.
	if isConst {
		g.emit(asm.Mov.Imm(asm.R3, 0))
		for k := range len(c) {
			g.quietly(out, func() {
				g.ld(asm.R4, i)
				if k > 0 {
					g.emit(asm.Add.Imm(asm.R4, int32(k)))
				}
				g.elemPtr(s, 1)
			})
			g.emit(asm.LoadMem(asm.R1, asm.R0, 0, asm.Byte))
			g.emit(asm.Xor.Imm(asm.R1, int32(c[k])))
			g.emit(asm.Or.Reg(asm.R3, asm.R1))
		}
		g.emit(asm.Mov.Reg(asm.R1, asm.R3))
	} else {
		inner, end := g.e.newLabel(g.name), g.e.newLabel(g.name)
		g.quietly(out, func() {
			g.ld(asm.R4, i)
			g.elemPtr(s, 1)
		})
		g.emit(storeImm(acc.off, 0))
		g.emit(storeImm(j.off, 0))
		g.e.label(inner)
		g.ld(asm.R3, j)
		g.bound(asm.R1, m)
		g.emit(asm.JGE.Reg(asm.R3, asm.R1, end))
		g.quietly(out, func() {
			g.ld(asm.R4, i)
			g.emit(asm.Add.Reg(asm.R4, asm.R3))
			g.elemPtr(s, 1)
			g.emit(asm.LoadMem(asm.R1, asm.R0, 0, asm.Byte))
			g.ld(asm.R4, j)
			g.elemPtr(sub, 1)
			g.emit(asm.LoadMem(asm.R2, asm.R0, 0, asm.Byte))
		})
		g.emit(asm.Xor.Reg(asm.R1, asm.R2))
		g.ld(asm.R2, acc)
		g.emit(asm.Or.Reg(asm.R2, asm.R1))
		g.st(acc, asm.R2)
		g.ld(asm.R3, j)
		g.emit(asm.Add.Imm(asm.R3, 1))
		g.st(j, asm.R3)
		g.emit(asm.Ja.Label(inner))
		g.e.label(end)
		g.ld(asm.R1, acc)
	}
	g.emit(asm.Sub.Imm(asm.R1, 1))
	g.emit(asm.RSh.Imm(asm.R1, 63))
	each()
	g.emit(asm.Ja.Label(loop))
	g.e.label(out)
}

// lastIndex compiles strings.LastIndex(s, sub): the place of the last sub
// in s, or -1. Like LastIndexByte it goes through s from the start.
func lastIndex(g *fgen, v *ssa.Call, args []ssa.Value) {
	s, sub := args[0], args[1]
	if !g.bytesOnly("searched", s, sub) {
		return
	}
	switch {
	case nilSlice(sub):
		g.lenInto(s) // the empty string is at the end as well
		g.set(v, asm.R0)
		return
	case nilSlice(s):
		// Only the empty string is in the empty string.
		g.lenInto(sub)
		g.isZero()
		g.emit(asm.Sub.Imm(asm.R0, 1))
		g.set(v, asm.R0)
		return
	}
	n, i, last := g.temp(8), g.temp(8), g.temp(8)
	g.emit(storeImm(last.off, 0)) // one more than the index: 0 is none
	none := g.e.newLabel(g.name)
	if _, isConst := strConst(sub); !isConst {
		// The empty string is at the end as well.
		filled := g.e.newLabel(g.name)
		g.lenInto(sub)
		g.emit(asm.JNE.Imm(asm.R0, 0, filled))
		g.lenInto(s)
		g.emit(asm.Add.Imm(asm.R0, 1))
		g.st(last, asm.R0)
		g.emit(asm.Ja.Label(none))
		g.e.label(filled)
	}
	g.places(s, sub, n, i, none, func() {
		// last += here * (i + 1 - last)
		g.ld(asm.R2, i)
		g.emit(asm.Add.Imm(asm.R2, 1))
		g.st(i, asm.R2)
		g.ld(asm.R3, last)
		g.emit(asm.Sub.Reg(asm.R2, asm.R3))
		g.emit(asm.Mul.Reg(asm.R2, asm.R1))
		g.emit(asm.Add.Reg(asm.R3, asm.R2))
		g.st(last, asm.R3)
	})
	g.e.label(none)
	g.forget(asm.R0, last)
	g.emit(asm.Sub.Imm(asm.R0, 1))
	g.set(v, asm.R0)
}

// count compiles strings.Count(s, sub): how often sub is in s, not counting
// one that starts inside the one before. With an empty sub Go gives one
// more than the number of characters; here it is one more than the number
// of bytes, which is the same for ASCII.
func count(g *fgen, v *ssa.Call, args []ssa.Value) {
	s, sub := args[0], args[1]
	if !g.bytesOnly("counted", s, sub) {
		return
	}
	if nilSlice(sub) {
		g.lenInto(s)
		g.emit(asm.Add.Imm(asm.R0, 1))
		g.set(v, asm.R0)
		return
	}
	total := g.temp(8)
	g.emit(storeImm(total.off, 0))
	if nilSlice(s) {
		// Nothing is in the empty string but the empty string, once.
		g.lenInto(sub)
		g.isZero()
		g.set(v, asm.R0)
		return
	}
	c, isConst := strConst(sub)
	n, i, skip, size := g.temp(8), g.temp(8), g.temp(8), g.temp(8)
	none, done := g.e.newLabel(g.name), g.e.newLabel(g.name)
	g.emit(storeImm(skip.off, 0)) // places left that are inside the last one counted
	if isConst {
		g.emit(storeImm(size.off, int64(len(c)-1)))
	} else {
		// Every place has the empty string: one more than there are bytes.
		filled := g.e.newLabel(g.name)
		g.lenInto(sub)
		g.emit(asm.JNE.Imm(asm.R0, 0, filled))
		g.lenInto(s)
		g.emit(asm.Add.Imm(asm.R0, 1))
		g.st(total, asm.R0)
		g.emit(asm.Ja.Label(done))
		g.e.label(filled)
		g.emit(asm.Sub.Imm(asm.R0, 1))
		g.st(size, asm.R0)
	}
	g.places(s, sub, n, i, none, func() {
		// free = skip == 0; hit = here & free; total += hit
		g.ld(asm.R2, skip)
		g.emit(asm.Mov.Reg(asm.R3, asm.R2))
		g.emit(asm.Sub.Imm(asm.R3, 1))
		g.emit(asm.RSh.Imm(asm.R3, 63))
		g.emit(asm.And.Reg(asm.R1, asm.R3))
		g.ld(asm.R4, total)
		g.emit(asm.Add.Reg(asm.R4, asm.R1))
		g.st(total, asm.R4)
		// skip = hit * (len(sub) - 1) + !free * (skip - 1)
		g.emit(asm.Xor.Imm(asm.R3, 1))
		g.emit(asm.Sub.Imm(asm.R2, 1))
		g.emit(asm.Mul.Reg(asm.R2, asm.R3))
		g.ld(asm.R4, size)
		g.emit(asm.Mul.Reg(asm.R4, asm.R1))
		g.emit(asm.Add.Reg(asm.R2, asm.R4))
		g.st(skip, asm.R2)
		g.ld(asm.R2, i)
		g.emit(asm.Add.Imm(asm.R2, 1))
		g.st(i, asm.R2)
	})
	g.e.label(none)
	g.e.label(done)
	g.forget(asm.R0, total)
	g.set(v, asm.R0)
}

func init() {
	for _, pkg := range []string{"strings.", "bytes."} {
		intrinsics[pkg+"LastIndex"] = lastIndex
		intrinsics[pkg+"Count"] = count
		intrinsics[pkg+"IndexAny"] = indexAny(pkg+"IndexAny", false)
		intrinsics[pkg+"ContainsAny"] = indexAny(pkg+"ContainsAny", true)
		intrinsics[pkg+"Trim"] = trimSet(pkg+"Trim", true, true)
		intrinsics[pkg+"TrimLeft"] = trimSet(pkg+"TrimLeft", true, false)
		intrinsics[pkg+"TrimRight"] = trimSet(pkg+"TrimRight", false, true)
		for _, fn := range []string{"Trim", "TrimLeft", "TrimRight"} {
			partOfArg[pkg+fn] = true
		}
	}
}
