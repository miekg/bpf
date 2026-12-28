package compiler

import (
	"go/ast"
	"go/types"

	"github.com/cilium/ebpf/asm"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
)

// A range over a string gives runes, not bytes: every round decodes UTF-8.
// The decoding is Go, StringNext in klib/lang, which the compiler loads
// with a program that has such a loop and calls once a round:
//
//	for i, r := range s        t0 = range s
//	                           t1 = next t0          (ok, i, r)
//
// What the loop keeps is where in the string it is, a number in the frame.
// Where the program may call kernel functions the loop also has the
// kernel's iterator, of as many rounds as the string has bytes, which is
// the most it can make: it is not asked for its numbers, only whether there
// is another round, so that the verifier checks the loop as it does a range
// over numbers (see iter.go) and not round by round.

// langPkg is the package of what the compiler calls itself.
const langPkg = BPFPkg + "/klib/lang"

// A strRange is one range over a string.
type strRange struct {
	rng  *ssa.Range
	idx  loc        // the byte the next rune starts at
	loop *rangeLoop // its iterator, if it has one
}

// rangesString reports whether a package has a range over a string.
func rangesString(p *packages.Package) bool {
	if p.TypesInfo == nil {
		return false
	}
	found := false
	for _, file := range p.Syntax {
		ast.Inspect(file, func(n ast.Node) bool {
			if r, ok := n.(*ast.RangeStmt); ok && !found {
				if t := p.TypesInfo.TypeOf(r.X); t != nil && isString(t) {
					found = true
				}
			}
			return !found
		})
	}
	return found
}

// findStrRanges gives the ranges over strings of the function their frame
// space, and their iterators.
func (g *fgen) findStrRanges() {
	g.strRanges = map[*ssa.Range]*strRange{}
	for _, b := range g.f.Blocks {
		for _, ins := range b.Instrs {
			next, ok := ins.(*ssa.Next)
			if !ok || !next.IsString {
				continue
			}
			rng := next.Iter.(*ssa.Range)
			s := &strRange{rng: rng, idx: g.alloc(8)}
			g.strRanges[rng] = s
			if !g.c.iterLoops {
				continue
			}
			// The loop: the blocks that get back to the one with next.
			r := &rangeLoop{test: b, str: true, blocks: map[*ssa.BasicBlock]bool{b: true}, exits: map[*ssa.BasicBlock]bool{}}
			var work []*ssa.BasicBlock
			for _, p := range b.Preds {
				if b.Dominates(p) {
					work = append(work, p)
				}
			}
			for len(work) > 0 {
				x := work[len(work)-1]
				work = work[:len(work)-1]
				if !r.blocks[x] {
					r.blocks[x] = true
					work = append(work, x.Preds...)
				}
			}
			for x := range r.blocks {
				for _, succ := range x.Succs {
					if !r.blocks[succ] {
						r.exits[succ] = true
					}
				}
			}
			r.it, r.flag = g.alloc(8), g.alloc(8)
			g.loops = append(g.loops, r)
			s.loop = r
		}
	}
}

// strRange compiles t = range s: the loop starts at the first byte.
func (g *fgen) strRange(v *ssa.Range) {
	s := g.strRanges[v]
	if s == nil {
		return // a range that nothing takes the next of
	}
	g.emit(storeImm(s.idx.off, 0))
	if s.loop == nil {
		return
	}
	g.emit(asm.Mov.Imm(asm.R0, 0))
	g.forgetSlot(s.idx.off)
	g.lenInto(v.X)
	g.emit(asm.Mov.Reg(asm.R3, asm.R0))
	g.emit(asm.JGT.Imm(asm.R3, maxRounds, g.panicLabel()))
	g.emit(asm.Mov.Imm(asm.R2, 0))
	g.iterArg(s.loop)
	g.kcall("bpf_iter_num_new")
	g.emit(storeImm(s.loop.flag.off, 1))
}

// forgetSlot makes the verifier forget what it knows about the number in the
// frame at off, by adding R0, which must be 0, to it with an atomic
// instruction: after one of those it takes the memory to hold any number.
//
// With the iterator the verifier goes round a loop until what it knows
// stops changing, and it only ever lets go of numbers it has not had to
// know exactly. Where the loop is in the string would be 0, then 1, then 2,
// and the rune and its size are a different pair for every path through
// StringNext, each of which it would follow to the end of the round on its
// own. A number it knows nothing of is the same on all of them.
func (g *fgen) forgetSlot(off int16) {
	ins := asm.StoreXAdd(asm.R10, asm.R0, asm.DWord)
	ins.Offset = off
	g.emit(ins)
}

// strNext compiles (ok, i, r) = next t for a range over a string.
func (g *fgen) strNext(v *ssa.Next) {
	s := g.strRanges[v.Iter.(*ssa.Range)]
	str := s.rng.X
	var step *ssa.Function
	if pkg := g.f.Prog.ImportedPackage(langPkg); pkg != nil {
		step = pkg.Func("StringNext")
	}
	if step == nil {
		g.errorf("ranging over a string needs %s, which is not loaded", langPkg)
		return
	}
	dst := g.loc(v)
	tup := v.Type().(*types.Tuple)
	at := func(i int) int16 { // where element i of the tuple is
		off := dst.off
		for j := range i {
			off += int16(g.slotSize(tup.At(j).Type()))
		}
		return off
	}
	done, end := g.e.newLabel(g.name), g.e.newLabel(g.name)
	if s.loop != nil {
		g.iterArg(s.loop)
		g.kcall("bpf_iter_num_next")
		g.emit(asm.JEq.Imm(asm.R0, 0, done))
	}
	// Is there a byte left? (The string is still where it was: a range
	// over it keeps it, see useSites.)
	g.lenInto(str)
	g.emit(asm.LoadMem(asm.R1, asm.R10, s.idx.off, asm.DWord))
	g.emit(asm.JGE.Reg(asm.R1, asm.R0, done))

	// StringNext(s, i): its two results, the size and the rune, come back
	// through a pointer: to where i and r of the tuple are, if the loop
	// has both (what it does not use has no place in the tuple), and the
	// size is then changed for i.
	has := func(i int) bool { return g.slotSize(tup.At(i).Type()) > 0 }
	size, r := at(1), at(2)
	if !has(1) || !has(2) {
		res := g.temp(16)
		size, r = res.off, res.off+8
	}
	g.emit(asm.Mov.Reg(asm.R1, asm.R10))
	g.emit(asm.Add.Imm(asm.R1, int32(size)))
	for i := range int16(sliceWords) {
		if nilSlice(str) {
			g.emit(asm.Mov.Imm(asm.R2+asm.Register(i), 0))
			continue
		}
		g.emit(asm.LoadMem(asm.R2+asm.Register(i), asm.R10, g.loc(str).off+8*i, asm.DWord))
	}
	g.emit(asm.LoadMem(asm.R5, asm.R10, s.idx.off, asm.DWord))
	pk := variant([]skind{g.sk(str)})
	g.emit(asm.Call.Label(variantName(step, pk)))
	if g.c.mayPanic(step) {
		g.emit(asm.JNE.Imm(asm.R0, 0, g.panicLabel()))
	}
	g.callees = append(g.callees, target{step, pk})
	if s.loop != nil {
		// The size and the rune, which the verifier knows too well:
		// a different pair on every way through StringNext.
		g.emit(asm.Mov.Imm(asm.R0, 0))
		g.forgetSlot(size)
		g.forgetSlot(r)
	}
	if has(2) {
		// The rune is 32 bits there: make it the whole word that a
		// value in the frame is.
		g.emit(asm.LoadMem(asm.R2, asm.R10, r, asm.Word))
		g.emit(asm.LSh.Imm(asm.R2, 32))
		g.emit(asm.ArSh.Imm(asm.R2, 32))
		g.emit(asm.StoreMem(asm.R10, at(2), asm.R2, asm.DWord))
	}
	g.emit(asm.LoadMem(asm.R1, asm.R10, s.idx.off, asm.DWord))
	g.emit(asm.LoadMem(asm.R2, asm.R10, size, asm.DWord))
	if has(1) {
		g.emit(asm.StoreMem(asm.R10, at(1), asm.R1, asm.DWord)) // i
	}
	g.emit(asm.Add.Reg(asm.R1, asm.R2))
	g.emit(asm.StoreMem(asm.R10, s.idx.off, asm.R1, asm.DWord))
	g.emit(storeImm(at(0), 1))
	g.emit(asm.Ja.Label(end))
	g.e.label(done)
	g.emit(storeImm(at(0), 0))
	g.e.label(end)
}
