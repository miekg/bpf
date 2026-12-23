package compiler

import (
	"github.com/cilium/ebpf/asm"
	"golang.org/x/tools/go/ssa"
)

// recover
//
// A panic here is a jump to the end of the function, where the deferred
// calls run and the function tells its caller that it panicked (see run and
// runDefers). recover is what a deferred call uses to stop that: the
// function then returns as if it had got to a return, with its results as
// they are, which the deferred call may have set.
//
// The function that can be recovered keeps a word in its frame: 1 while it
// is panicking. A function that calls recover gets a pointer to such a word
// as one more parameter, behind the others. Where it is deferred, that is
// the word of the function deferring it; where it is called like any other
// function, it points to a zero, and recover gives nil, as in Go. recover
// reads the word and sets it to zero. When the deferred calls are done, a
// panicking function whose word is zero goes to the block go/ssa has made
// for this, which returns the results.

// recovers reports whether fn calls recover itself.
func (c *compiler) recovers(fn *ssa.Function) bool {
	if r, ok := c.recovering[fn]; ok {
		return r
	}
	r := false
	for _, b := range fn.Blocks {
		for _, ins := range b.Instrs {
			if call, ok := ins.(*ssa.Call); ok {
				if b, ok := call.Common().Value.(*ssa.Builtin); ok && b.Name() == "recover" {
					r = true
				}
			}
		}
	}
	c.recovering[fn] = r
	return r
}

// recoverSetup gives a function with a deferred call that recovers its
// state, and a program that calls recover itself a state to ask about.
func (g *fgen) recoverSetup() {
	if g.c.recovers(g.f) {
		if g.c.globalFn[g.f] {
			g.errorf("a //bpf:global function cannot call recover: it gets one more parameter than the kernel is told about")
		}
		if g.entry {
			// Nothing defers a program: there is never a panic to find.
			calm := g.alloc(8)
			g.recArg = g.alloc(8)
			g.emit(storeImm(calm.off, 0))
			g.emit(asm.Mov.Reg(asm.R0, asm.R10))
			g.emit(asm.Add.Imm(asm.R0, int32(calm.off)))
			g.emit(asm.StoreMem(asm.R10, g.recArg.off, asm.R0, asm.DWord))
		}
	}
	for _, s := range g.defers {
		if !s.unlock && s.kfunc == "" && g.c.recovers(s.callee) && g.f.Recover != nil {
			g.recovered = true
		}
	}
	if !g.recovered {
		return
	}
	g.state = g.alloc(8)
	g.emit(storeImm(g.state.off, 0))
	// The block that a recovered panic goes on in is only reached from the
	// end of the function, and only if something in it can panic. The
	// verifier wants every instruction to be on some path, so here is one:
	// it is never taken, and the verifier sees that as well.
	g.emit(asm.LoadMem(asm.R0, asm.R10, g.state.off, asm.DWord))
	g.emit(asm.JNE.Imm(asm.R0, 0, g.blockLabel(g.f.Recover)))
}

// recoverCall compiles recover(): what there is to recover from, which is
// nil or not, and no more panic.
func (g *fgen) recoverCall(v *ssa.Call) {
	if g.cb != nil {
		g.errorf("recover cannot be called in a range over a map")
		return
	}
	g.emit(asm.LoadMem(asm.R1, asm.R10, g.recArg.off, asm.DWord))
	g.emit(asm.LoadMem(asm.R0, asm.R1, 0, asm.DWord))
	g.emit(asm.Instruction{OpCode: asm.StoreImmOp(asm.DWord), Dst: asm.R1})
	// An interface value: something of no type (tagPanic is 1, as the
	// word is), or nil.
	l := g.loc(v)
	g.emit(asm.StoreMem(asm.R10, l.off, asm.R0, asm.DWord))
	g.emit(storeImm(l.off+8, 0))
}
