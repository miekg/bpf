package compiler

import (
	"slices"
	"sort"

	"github.com/cilium/ebpf/asm"
	"golang.org/x/tools/go/ssa"

	"github.com/miekg/bpf/rt"
)

// defer works without a list of deferred calls on a heap. A defer statement
// that is not in a loop runs at most once per call of its function, so each
// one gets a flag and room for its arguments in the frame. The statement
// stores the arguments and sets the flag. Every return, and the panic exit,
// goes through one piece of code at the end of the function that runs the
// calls whose flag is set, last deferred first.
//
// "Last deferred first" needs no bookkeeping either: without loops, the
// statements that ran did so in the order the blocks of the function are
// laid out along any path (a topological order), so going through them in
// the reverse of that order is the reverse of the order they ran in.
type deferSite struct {
	ins    *ssa.Defer
	callee *ssa.Function
	kfunc  string // set when the callee is a kernel function
	unlock bool   // defer mu.Unlock() on a sync.Mutex
	pk     string // which variant of the callee, see slices.go
	flag   loc
	args   loc // the arguments, one slot each, in order
	res    loc // where the callee puts results nobody looks at
}

// findDefers collects the defer statements of the function and gives them
// their frame space.
func (g *fgen) findDefers() {
	f := g.f
	// Reverse postorder of the blocks.
	order := map[*ssa.BasicBlock]int{}
	seen := map[*ssa.BasicBlock]bool{}
	var post []*ssa.BasicBlock
	var visit func(b *ssa.BasicBlock)
	visit = func(b *ssa.BasicBlock) {
		seen[b] = true
		for _, s := range b.Succs {
			if !seen[s] {
				visit(s)
			}
		}
		post = append(post, b)
	}
	if len(f.Blocks) > 0 {
		visit(f.Blocks[0])
	}
	for i, b := range post {
		order[b] = len(post) - i
	}
	inLoop := func(b *ssa.BasicBlock) bool {
		reached := map[*ssa.BasicBlock]bool{}
		work := append([]*ssa.BasicBlock(nil), b.Succs...)
		for len(work) > 0 {
			x := work[len(work)-1]
			work = work[:len(work)-1]
			if x == b {
				return true
			}
			if !reached[x] {
				reached[x] = true
				work = append(work, x.Succs...)
			}
		}
		return false
	}

	for _, b := range f.Blocks {
		for _, ins := range b.Instrs {
			d, ok := ins.(*ssa.Defer)
			if !ok {
				continue
			}
			g.pos = d.Pos()
			com := d.Common()
			callee, _ := g.c.calleeOf(g.f, g.pk, com)
			switch {
			case inLoop(b):
				g.errorf("defer in a loop is not supported in BPF")
				continue
			case com.IsInvoke() || callee == nil:
				g.errorf("defer is supported for calls of functions and methods of this package, not for function values or builtins, in BPF")
				continue
			}
			origin := callee
			if o := callee.Origin(); o != nil {
				origin = o
			}
			s := &deferSite{ins: d, callee: callee, kfunc: g.c.kfuncs[origin], unlock: origin.RelString(nil) == mutexUnlock}
			if s.kfunc == "" && !s.unlock && !g.c.ours(callee) {
				g.errorf("defer is supported for calls of functions of this package in BPF; wrap %s in one", origin.RelString(nil))
				continue
			}
			size := 0
			passed, ok := g.callArgs(com)
			if !ok {
				continue
			}
			for _, a := range passed {
				switch g.kindOf(a.Type()) {
				case kScalar, kSlice, kAgg:
					size += g.slotSize(a.Type())
				default:
					g.errorf("%s", why(a.Type()))
				}
			}
			if s.kfunc != "" && len(com.Args) > 5 {
				g.errorf("kernel function %s: at most five arguments can be passed", s.kfunc)
				continue
			}
			s.flag = g.alloc(8)
			if size > 0 {
				s.args = g.alloc(size)
			}
			if s.kfunc == "" && !s.unlock {
				s.pk = g.calleeVariant(com)
				if g.c.resultPtr(g, callee) {
					s.res = g.alloc(g.slotSize(callee.Signature.Results()))
				}
			}
			g.defers = append(g.defers, s)
		}
	}
	sort.SliceStable(g.defers, func(i, j int) bool {
		return order[g.defers[i].ins.Block()] < order[g.defers[j].ins.Block()]
	})
	if len(g.defers) > 0 {
		g.retVal = g.alloc(8)
	}
}

func (g *fgen) exitLabel() string { return g.name + ".exit" }

// deferCall compiles the defer statement itself: the arguments are evaluated
// and kept, as Go does, and the call is marked as due.
func (g *fgen) deferCall(d *ssa.Defer) {
	for _, s := range g.defers {
		if s.ins != d {
			continue
		}
		off := s.args.off
		passed, _, _ := g.c.callArgs(g.f, g.pk, d.Common())
		for _, a := range passed {
			size := g.slotSize(a.Type())
			g.copyTo(loc{off: off, size: size}, a)
			off += int16(size)
		}
		g.emit(storeImm(s.flag.off, 1))
	}
}

// runDefers is where a function with defer statements makes the deferred
// calls that are due, last one first. Every return comes here (deferPoint)
// and is gone back to afterwards; a panic comes here and returns from here.
func (g *fgen) runDefers() {
	g.e.label(g.exitLabel())
	for _, s := range slices.Backward(g.defers) {

		g.pos = s.ins.Pos()
		skip := g.e.newLabel(g.name)
		g.emit(asm.LoadMem(asm.R1, asm.R10, s.flag.off, asm.DWord))
		g.emit(asm.JEq.Imm(asm.R1, 0, skip))
		// Not due any more, whatever happens: a deferred call that
		// panics comes back here for the others.
		g.emit(storeImm(s.flag.off, 0))

		// One loader per machine word of the call, as in fgen.call.
		var words []func(r asm.Register)
		ptr := func(off int16) func(asm.Register) {
			return func(r asm.Register) {
				g.emit(asm.Mov.Reg(r, asm.R10))
				g.emit(asm.Add.Imm(r, int32(off)))
			}
		}
		load := func(off int16) func(asm.Register) {
			return func(r asm.Register) { g.emit(asm.LoadMem(r, asm.R10, off, asm.DWord)) }
		}
		if s.res.size > 0 {
			words = append(words, ptr(s.res.off))
		}
		off := s.args.off
		passed, _, _ := g.c.callArgs(g.f, g.pk, s.ins.Common())
		for _, a := range passed {
			switch g.kindOf(a.Type()) {
			case kScalar:
				words = append(words, load(off))
			case kSlice:
				for w := range int16(sliceWords) {
					words = append(words, load(off+8*w))
				}
			case kAgg:
				words = append(words, ptr(off)) // the callee copies it
			}
			off += int16(g.slotSize(a.Type()))
		}
		if !s.unlock && s.kfunc == "" && g.c.recovers(s.callee) {
			words = append(words, ptr(g.state.off))
		}
		if len(words) > 5 {
			// Four in registers and a pointer to a block with the rest.
			rest := words[4:]
			block := g.temp(8 * len(rest))
			for i, w := range rest {
				w(asm.R1)
				g.emit(asm.StoreMem(asm.R10, block.off+int16(8*i), asm.R1, asm.DWord))
			}
			words = append(words[:4:4], ptr(block.off))
		}
		for i, w := range words {
			w(asm.R1 + asm.Register(i))
		}
		if s.unlock {
			g.emit(asm.FnSpinUnlock.Call())
		} else if s.kfunc != "" {
			g.e.relos = append(g.e.relos, rt.Relo{Insn: len(g.e.insns), Kfunc: s.kfunc})
			g.emit(asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call), Src: asm.PseudoKfuncCall})
		} else {
			g.emit(asm.Call.Label(variantName(s.callee, s.pk)))
			if g.c.mayPanic(s.callee) {
				g.emit(asm.JNE.Imm(asm.R0, 0, g.panicLabel()))
			}
			g.callees = append(g.callees, target{s.callee, s.pk})
		}
		g.e.label(skip)
	}
	// Back to the return that came here, which works out the result now:
	// a deferred call may have changed it. Or it was a panic.
	g.emit(asm.LoadMem(asm.R1, asm.R10, g.retVal.off, asm.DWord))
	for i, back := range g.backs {
		g.emit(asm.JEq.Imm(asm.R1, int32(i+1), back))
	}
	if g.recovered {
		// It was a panic. A deferred call that recovered from it has
		// set the state back: go on where Go does, which returns the
		// results as they are.
		g.emit(asm.LoadMem(asm.R1, asm.R10, g.state.off, asm.DWord))
		g.emit(asm.JEq.Imm(asm.R1, 0, g.blockLabel(g.f.Recover)))
	}
	g.emit(asm.Mov.Imm(asm.R0, int32(g.panicStatus())))
	g.emit(asm.Return())
}

// deferPoint is where a return runs the deferred calls: it notes which
// return it is, goes to runDefers, and continues when that comes back.
func (g *fgen) deferPoint() {
	if len(g.defers) == 0 || g.cb != nil {
		return // in the body of a map loop: see the return there
	}
	back := g.e.newLabel(g.name)
	g.backs = append(g.backs, back)
	g.emit(storeImm(g.retVal.off, int64(len(g.backs))))
	g.emit(asm.Ja.Label(g.exitLabel()))
	g.e.label(back)
}
