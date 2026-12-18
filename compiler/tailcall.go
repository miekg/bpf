package compiler

import (
	"go/token"
	"go/types"

	"github.com/cilium/ebpf/asm"
	"golang.org/x/tools/go/ssa"
)

// Tail calls
//
// A package-level array of functions with the signature of a program is a
// program array, and calling one of its slots is a tail call: the program in
// the slot takes over, with the same context, and its result is the result
// of the whole run. In Go terms that is
//
//	return stages[i](ctx)
//
// in the program's own function, which is the only place it is allowed: in
// a function further down, Go would come back to the caller, and BPF would
// not.
//
// A tail call to an empty slot does nothing and execution goes on. Go has a
// word for an empty slot, nil, and for what calling it does, a panic, so the
// plain form above ends the program the way a panic does. The form that
// tests first,
//
//	if f := stages[i]; f != nil {
//		return f(ctx)
//	}
//
// goes on after the if instead. BPF cannot look into a slot: the test is
// compiled as the tail call itself, and coming back from it is the answer
// "nil". That is why the test has to be followed by the call and nothing
// else.

// tail is one tail call.
type tail struct {
	m     *Map
	index ssa.Value
	slot  *ssa.UnOp // the load of the function value
}

// slotOf reports whether v is the value of a slot of a program array.
func (g *fgen) slotOf(v ssa.Value) *tail {
	u, ok := v.(*ssa.UnOp)
	if !ok || u.Op != token.MUL {
		return nil
	}
	ia, ok := u.X.(*ssa.IndexAddr)
	if !ok {
		return nil
	}
	gl, ok := ia.X.(*ssa.Global)
	if !ok {
		return nil
	}
	obj, _ := gl.Object().(*types.Var)
	m := g.c.maps[obj]
	if m == nil || m.Sig == nil {
		return nil
	}
	return &tail{m: m, index: ia.Index, slot: u}
}

// nilTest reports whether v compares a slot of a program array with nil,
// and with which operator.
func (g *fgen) nilTest(v ssa.Value) (*tail, token.Token) {
	b, ok := v.(*ssa.BinOp)
	if !ok || b.Op != token.EQL && b.Op != token.NEQ {
		return nil, 0
	}
	for _, pair := range [][2]ssa.Value{{b.X, b.Y}, {b.Y, b.X}} {
		if c, ok := pair[1].(*ssa.Const); ok && c.Value == nil {
			if t := g.slotOf(pair[0]); t != nil {
				return t, b.Op
			}
		}
	}
	return nil, 0
}

// findTails finds the tail calls and the nil tests in front of them.
func (g *fgen) findTails() {
	g.tails = map[*ssa.Call]*tail{}
	g.tailIfs = map[*ssa.If]*tailIf{}
	g.dead = map[*ssa.BasicBlock]bool{}
	for _, b := range g.f.Blocks {
		for _, ins := range b.Instrs {
			switch v := ins.(type) {
			case *ssa.Call:
				if v.Common().IsInvoke() {
					continue
				}
				t := g.slotOf(v.Common().Value)
				if t == nil {
					continue
				}
				g.pos = v.Pos()
				g.tails[v] = t
				g.skip[t.slot] = true
				g.elide[t.slot] = true // the index is read at the call
				g.checkTail(v, t)
			case *ssa.If:
				t, op := g.nilTest(v.Cond)
				if t == nil {
					continue
				}
				g.pos = v.Cond.Pos()
				isNil, call := b.Succs[0], b.Succs[1]
				if op == token.NEQ {
					isNil, call = call, isNil
				}
				g.skip[t.slot] = true
				g.elide[t.slot] = true
				g.skip[v.Cond.(*ssa.BinOp)] = true
				g.fused[v.Cond] = true // read by the branch
				if !g.onlyTail(call, t) || len(call.Preds) != 1 {
					g.errorf("%s: a test of a program slot against nil must be followed at once by the call, as in: if f := %s[i]; f != nil { return f(ctx) }", t.m.Name, t.m.Name)
					continue
				}
				for _, r := range g.c.loops[g.f] {
					if r.blocks[b] {
						g.errorf("%s: a program slot cannot be tested against nil in a range loop; call it without the test, or use a loop with three clauses", t.m.Name)
					}
				}
				g.tailIfs[v] = &tailIf{tail: t, isNil: isNil, ctx: call.Instrs[len(call.Instrs)-2].(*ssa.Call).Common().Args[0]}
				g.dead[call] = true
			}
		}
	}
}

// tailIf is a branch on whether a program slot is nil.
type tailIf struct {
	*tail
	isNil *ssa.BasicBlock // where to go on when it is
	ctx   ssa.Value
}

// onlyTail reports whether block b does nothing but return the result of
// calling the slot t names.
func (g *fgen) onlyTail(b *ssa.BasicBlock, t *tail) bool {
	var ins []ssa.Instruction
	for _, i := range b.Instrs {
		switch i := i.(type) {
		case *ssa.DebugRef:
		case *ssa.IndexAddr:
		case *ssa.UnOp:
			if g.slotOf(i) == nil {
				return false
			}
		default:
			ins = append(ins, i)
		}
	}
	if len(ins) != 2 {
		return false
	}
	call, ok := ins[0].(*ssa.Call)
	if !ok || call.Common().IsInvoke() || b.Instrs[len(b.Instrs)-2] != ins[0] {
		return false
	}
	ret, ok := ins[1].(*ssa.Return)
	if !ok || len(ret.Results) != 1 || ret.Results[0] != call {
		return false
	}
	c := g.slotOf(call.Common().Value)
	return c != nil && c.m == t.m && c.index == t.index
}

// checkTail reports what is in the way of the tail call v.
func (g *fgen) checkTail(v *ssa.Call, t *tail) {
	name := t.m.Name
	switch {
	case !g.entry || g.cb != nil:
		g.errorf("%s: a program in an array can only be called from the function of the program itself: the call does not come back", name)
	case !types.Identical(t.m.Sig, g.f.Signature):
		g.errorf("%s holds programs of type %s, which this program, a %s, cannot hand over to", name, t.m.Sig, g.f.Signature)
	case len(v.Common().Args) != 1 || v.Common().Args[0] != g.f.Params[0]:
		g.errorf("%s: the program called takes the context of this program, %s", name, g.f.Params[0].Name())
	}
	refs := v.Referrers()
	ok := refs != nil && len(*refs) == 1
	if ok {
		ret, isRet := (*refs)[0].(*ssa.Return)
		ok = isRet && len(ret.Results) == 1 && ret.Results[0] == v
	}
	if !ok {
		g.errorf("%s: the call does not come back, so its result can only be returned: return %s[i](ctx)", name, name)
	} else {
		g.skip[(*refs)[0]] = true // never reached
	}
	for _, b := range g.f.Blocks {
		for _, ins := range b.Instrs {
			if _, isDefer := ins.(*ssa.Defer); isDefer {
				g.errorf("%s: a program that defers cannot hand over to another program: the deferred calls would not run", name)
				return
			}
		}
	}
	for _, l := range g.each {
		if l.body[v.Block()] {
			g.errorf("%s: a program in an array cannot be called from a range over a map", name)
		}
	}
}

// tailCall compiles the tail call itself. Execution goes on behind it when
// the slot is empty.
func (g *fgen) tailCall(t *tail, ctx ssa.Value) {
	i := g.use(t.index, asm.R3)
	// Go's bounds check. The kernel treats an index that is out of range
	// like an empty slot.
	g.emit(asm.JGE.Imm(i, int32(t.m.MaxEntries), g.panicLabel()))
	if i != asm.R3 {
		g.emit(asm.Mov.Reg(asm.R3, i))
	}
	g.reg(ctx, asm.R1)
	g.mapPtr(t.m, asm.R2)
	g.emit(asm.FnTailCall.Call())
}

// tailBranch compiles a branch on whether a program slot is nil: the tail
// call, and on to where the program continues when it is.
func (g *fgen) tailBranch(v *ssa.If, t *tailIf) {
	b := v.Block()
	g.tailCall(t.tail, t.ctx)
	which := 0
	if b.Succs[1] == t.isNil {
		which = 1
	}
	g.phiMoves(b, t.isNil, which)
	g.jump(t.isNil)
}
