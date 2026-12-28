package compiler

import (
	"go/token"

	"github.com/cilium/ebpf/asm"
	"github.com/miekg/bpf/rt"
	"golang.org/x/tools/go/ssa"
)

// The verifier follows an ordinary loop round by round, with the counter a
// number it knows, and gives up after a million instructions. The kernel
// also has a loop it checks differently: bpf_iter_num hands out the numbers
// of a range one at a time, and the verifier goes round until what it knows
// stops changing, which is after a few rounds whatever the range is.
//
// A range loop is compiled to that iterator:
//
//	for i := range n          for i, v := range s
//
// unless its bound is a small constant, or the program is of a type that
// older kernels do not let call kernel functions (see compileProgram). The
// counter of such a loop is only
// ever the next number, which is all the iterator can do; a loop with three
// clauses can do anything with its variable, and stays an ordinary loop.
//
// What go/ssa makes of a range loop is a block that adds one to the counter,
// compares it with the bound and goes to the body or on:
//
//	t1 = phi [before: -1, body: t2]        the counter
//	t2 = t1 + 1
//	t3 = t2 < bound
//	if t3 goto body else done
//
// (For a range over an integer the phi is in the body, and the first round
// is entered from a comparison of its own.) In its place comes
//
//	p = bpf_iter_num_next(&it)
//	if p == nil goto done
//	t2 = *p
//
// with the iterator made where the loop is entered, and destroyed wherever
// it is left, which the verifier insists on. Where it is left is not known
// in one place (break, return, goto, a panic), so a flag in the frame says
// whether the iterator exists, and every way out looks at it.

// plainRounds is the bound up to which a range loop with a constant bound
// is left as it is: the verifier is done with those quickly, and knows the
// counter exactly, where the iterator costs a call per round.
const plainRounds = 32

// maxRounds is what the kernel allows one iterator, BPF_MAX_LOOPS.
const maxRounds = 8 << 20

// A rangeLoop is a loop that is compiled to the kernel's iterator.
type rangeLoop struct {
	test  *ssa.BasicBlock // the block that counts and compares
	incr  *ssa.BinOp      // the counter, after adding one
	cmp   *ssa.BinOp      // the comparison with the bound
	bound ssa.Value
	first int64           // the first number the iterator gives
	enter *ssa.BasicBlock // the block before the loop
	str   bool            // a range over a string: see strrange.go

	blocks map[*ssa.BasicBlock]bool // the loop
	exits  map[*ssa.BasicBlock]bool // blocks outside it that it jumps to

	it, flag loc
}

// rangeLoops finds the loops of fn that become iterators.
func (c *compiler) rangeLoops(fn *ssa.Function) []*rangeLoop {
	if l, ok := c.loops[fn]; ok {
		return l
	}
	var loops []*rangeLoop
	for _, b := range fn.Blocks {
		if !c.iterLoops {
			break
		}
		if r := rangeLoopAt(b); r != nil {
			loops = append(loops, r)
		}
	}
	c.loops[fn] = loops
	return loops
}

// rangeLoopAt returns the range loop that b is the test of, if it is one.
func rangeLoopAt(b *ssa.BasicBlock) *rangeLoop {
	if len(b.Instrs) < 3 {
		return nil
	}
	br, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
	if !ok {
		return nil
	}
	cmp, ok := br.Cond.(*ssa.BinOp)
	if !ok || cmp.Op != token.LSS || cmp.Block() != b || len(*cmp.Referrers()) != 1 {
		return nil
	}
	incr, ok := cmp.X.(*ssa.BinOp)
	if !ok || incr.Op != token.ADD || incr.Block() != b {
		return nil
	}
	if one, ok := incr.Y.(*ssa.Const); !ok || one.Value == nil || one.Int64() != 1 {
		return nil
	}
	phi, ok := incr.X.(*ssa.Phi)
	if !ok {
		return nil
	}
	if c, ok := cmp.Y.(*ssa.Const); ok && (c.Value == nil || c.Int64() <= plainRounds) {
		return nil
	}

	// The loop: the blocks from which the block with the phi is reached
	// again without leaving through it.
	head := phi.Block()
	r := &rangeLoop{test: b, incr: incr, cmp: cmp, bound: cmp.Y, blocks: map[*ssa.BasicBlock]bool{head: true}, exits: map[*ssa.BasicBlock]bool{}}
	var work []*ssa.BasicBlock
	for i, p := range head.Preds {
		if head.Dominates(p) {
			if phi.Edges[i] != ssa.Value(incr) {
				return nil // counted some other way as well
			}
			work = append(work, p)
			continue
		}
		start, ok := phi.Edges[i].(*ssa.Const)
		if r.enter != nil || !ok || start.Value == nil || start.Int64() < -1 || start.Int64() > 0 {
			return nil
		}
		r.enter, r.first = p, start.Int64()+1
	}
	if r.enter == nil || len(work) == 0 {
		return nil
	}
	for len(work) > 0 {
		x := work[len(work)-1]
		work = work[:len(work)-1]
		if !r.blocks[x] {
			r.blocks[x] = true
			work = append(work, x.Preds...)
		}
	}
	if !r.blocks[b] || r.blocks[b.Succs[1]] || !r.blocks[b.Succs[0]] {
		return nil
	}
	// The bound is worked out before the loop, once.
	if ins, ok := r.bound.(ssa.Instruction); ok && r.blocks[ins.Block()] {
		return nil
	}
	// Nothing but the comparison and the phi look at the counter's
	// predecessor: the body sees the counter itself.
	for x := range r.blocks {
		for _, s := range x.Succs {
			if !r.blocks[s] {
				r.exits[s] = true
			}
		}
	}
	return r
}

// findLoops gives the range loops of the function their frame space.
func (g *fgen) findLoops() {
	for _, r := range g.c.rangeLoops(g.f) {
		l := *r
		l.it, l.flag = g.alloc(8), g.alloc(8)
		g.loops = append(g.loops, &l)
		g.skip[r.incr], g.skip[r.cmp] = true, true
	}
}

func (g *fgen) kcall(name string) {
	g.e.relos = append(g.e.relos, rt.Relo{Insn: len(g.e.insns), Kfunc: name})
	g.emit(asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call), Src: asm.PseudoKfuncCall})
}

func (g *fgen) iterArg(r *rangeLoop) {
	g.emit(asm.Mov.Reg(asm.R1, asm.R10))
	g.emit(asm.Add.Imm(asm.R1, int32(r.it.off)))
}

// loopEnter is called at the end of block b, before it branches: it makes
// the iterators of the loops that are entered from b.
func (g *fgen) loopEnter(b *ssa.BasicBlock) {
	for _, r := range g.loops {
		if r.enter != b {
			continue
		}
		// More rounds than the kernel gives one iterator would be none
		// at all. That is no loop to continue after quietly.
		if n, ok := g.imm(r.bound); ok {
			if int64(n) > maxRounds {
				g.errorf("a range loop can make at most %d rounds in BPF", maxRounds)
			}
			g.emit(asm.Mov.Imm(asm.R3, n))
		} else {
			g.reg(r.bound, asm.R3)
			over := asm.JSGT
			if _, signed := g.intInfo(r.bound.Type()); !signed {
				over = asm.JGT
			}
			g.emit(over.Imm(asm.R3, maxRounds, g.panicLabel()))
		}
		g.emit(asm.Mov.Imm(asm.R2, int32(r.first)))
		g.iterArg(r)
		g.kcall("bpf_iter_num_new")
		g.emit(storeImm(r.flag.off, 1))
	}
}

// loopNext compiles the end of the test block of r: the next number, or out.
func (g *fgen) loopNext(r *rangeLoop) {
	b := r.test
	body, done := b.Succs[0], b.Succs[1]
	out := g.e.newLabel(g.name)
	g.iterArg(r)
	g.kcall("bpf_iter_num_next")
	g.emit(asm.JEq.Imm(asm.R0, 0, out))
	g.emit(asm.LoadMem(asm.R0, asm.R0, 0, asm.Word))
	// The verifier does not know what range the numbers are from. Tell
	// it, with a comparison that is never true: an index into the packet
	// or an array has to have a bound.
	if n, ok := g.imm(r.bound); ok {
		g.emit(asm.JGE.Imm(asm.R0, n, out))
	} else {
		g.emit(asm.JGE.Reg(asm.R0, g.use(r.bound, asm.R1), out))
	}
	g.set(r.incr, asm.R0)
	g.phiMoves(b, body, 0)
	g.emit(asm.Ja.Label(g.blockLabel(body)))
	g.e.label(out)
	g.phiMoves(b, done, 0)
	g.jump(done)
}

// loopLeave destroys the iterators that exist: all of them before the
// function returns, or those of the loops that the block b is an exit of.
func (g *fgen) loopLeave(b *ssa.BasicBlock) {
	for _, r := range g.loops {
		if b != nil && !r.exits[b] {
			continue
		}
		g.loopDestroy(r)
	}
}

// loopDestroy destroys the iterator of r if it exists.
func (g *fgen) loopDestroy(r *rangeLoop) {
	skip := g.e.newLabel(g.name)
	g.emit(asm.LoadMem(asm.R1, asm.R10, r.flag.off, asm.DWord))
	g.emit(asm.JEq.Imm(asm.R1, 0, skip))
	g.iterArg(r)
	g.kcall("bpf_iter_num_destroy")
	g.emit(storeImm(r.flag.off, 0))
	g.e.label(skip)
}
