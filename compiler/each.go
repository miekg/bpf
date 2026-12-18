package compiler

import (
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/tools/go/ssa"

	"github.com/miekg/bpf/rt"
)

// A range over a map,
//
//	for k, v := range m { body }
//
// has no loop in BPF: a program cannot ask a map for its next key. What the
// kernel offers is bpf_for_each_map_elem, which calls a function of the
// program once for every entry. So the body of the loop is compiled as that
// function.
//
// A body is not a function, though. It reads and writes the variables around
// it, and it leaves with break, continue, return or a panic. Go would need a
// closure for that; here the body runs on the frame of the function it is
// part of:
//
//   - The helper passes a pointer on to the function it calls. That is the
//     frame pointer of the surrounding function, and the body keeps it in
//     R9, where the code around it has R10. Every value has the same place
//     in the frame for both, so the body is compiled like any other block,
//     and fgen.emit swaps the register.
//   - Values that live in R6-R8 are stored in the frame before the helper is
//     called and read back after it; the body does the reverse on entry and
//     on its way out. R9 is not given to values in such a function.
//   - The body returns 0 to the helper for "next entry" and 1 for "stop".
//     Before it stops it stores a number in the frame that says why, and the
//     code after the helper call goes where the body wanted to go: to the
//     target of a break or goto, to the function's return, or to its panic
//     exit.
//
// The verifier allows almost everything through a pointer to a caller's
// frame, with one exception that shows: a pointer to the stack cannot be
// stored there. A slice of an array on the stack is such a pointer, so the
// body cannot make or copy one.
type mapLoop struct {
	head *ssa.BasicBlock // the block with the "next" instruction
	next *ssa.Next
	m    *Map
	body map[*ssa.BasicBlock]bool // the loop without head
	done *ssa.BasicBlock          // where the loop goes when the map is exhausted

	name    string       // of the function the body becomes
	key     *ssa.Extract // the key and the value of the entry, if the body uses them
	val     *ssa.Extract
	code    loc               // why the body stopped; 0: it did not
	ret     loc               // what the function returns, if the body returned
	exits   []*ssa.BasicBlock // blocks outside the loop that the body jumps to
	usesRet bool
	usesBad bool
}

// Why a body stopped: codes 1 and up are an index into exits.
const (
	stopReturn = -1
	stopPanic  = -2
)

// findEach finds the loops over maps and gives them their frame space.
func (g *fgen) findEach() {
	for _, b := range g.f.Blocks {
		for _, ins := range b.Instrs {
			next, ok := ins.(*ssa.Next)
			if !ok || next.IsString {
				continue
			}
			g.pos = next.Iter.Pos()
			rng := next.Iter.(*ssa.Range)
			m := g.mapOf(rng.X)
			if m == nil {
				continue
			}
			if m.outer != nil {
				g.errorf("map %s: the kernel cannot go through a map that comes out of a map of maps", m.outer.Name)
				continue
			}
			switch m.Type {
			case ebpf.Hash, ebpf.LRUHash, ebpf.PerCPUHash, ebpf.LRUCPUHash, ebpf.Array, ebpf.PerCPUArray:
			default:
				g.errorf("map %s: the kernel cannot go through the entries of this kind of map", m.Name)
				continue
			}
			l := &mapLoop{head: b, next: next, m: m, body: map[*ssa.BasicBlock]bool{}}
			l.name = fmt.Sprintf("%s.each%d", g.name, len(g.each))
			// The loop: the blocks that get back to head.
			var work []*ssa.BasicBlock
			for _, p := range b.Preds {
				if b.Dominates(p) {
					work = append(work, p)
				}
			}
			for len(work) > 0 {
				x := work[len(work)-1]
				work = work[:len(work)-1]
				if x != b && !l.body[x] {
					l.body[x] = true
					work = append(work, x.Preds...)
				}
			}
			l.done = b.Succs[1]
			g.skip[b.Instrs[len(b.Instrs)-1]] = true // the branch on "is there another entry"
			for _, ref := range *next.Referrers() {
				ex, ok := ref.(*ssa.Extract)
				if !ok {
					continue
				}
				size := 8
				switch ex.Index {
				case 1:
					size = g.slotSize(m.Key)
				case 2:
					if !m.ValuePtr {
						size = g.slotSize(m.Value)
					}
				}
				at := g.alloc(size)
				g.locs[ex] = at
				switch ex.Index {
				case 0:
					g.skip[ex] = true
				case 1:
					l.key = ex
				case 2:
					l.val = ex
				}
			}
			l.code, l.ret = g.alloc(8), g.alloc(8)
			g.each = append(g.each, l)
		}
	}
	for _, l := range g.each {
		for _, o := range g.each {
			if o != l && l.body[o.head] {
				g.pos = o.next.Iter.Pos()
				g.errorf("a range over a map inside a range over a map is not supported in BPF")
			}
		}
		for _, r := range g.c.rangeLoops(g.f) {
			if r.enter == l.head {
				g.errorf("internal error: a loop starts in the block that goes through map %s", l.m.Name)
			}
		}
	}
	if len(g.each) > 0 {
		for i := range g.shadow {
			g.shadow[i] = g.alloc(8)
		}
	}
}

// eachRegs are the registers that values of a function with a map loop can
// live in. R9 is the frame pointer of the loop's body.
var eachRegs = homeRegs[:3]

// saveHomes puts the registers that values live in into the frame, where
// the other side of a helper's call of the body finds them, and loadHomes
// takes them out.
func (g *fgen) saveHomes() {
	for i, r := range eachRegs {
		g.emit(asm.StoreMem(asm.R10, g.shadow[i].off, r, asm.DWord))
	}
}

func (g *fgen) loadHomes() {
	for i, r := range eachRegs {
		g.emit(asm.LoadMem(r, asm.R10, g.shadow[i].off, asm.DWord))
	}
}

// eachCall compiles the loop itself, at the "next" instruction: one call of
// the helper, and then to wherever the body, or the end of the map, leads.
func (g *fgen) eachCall(l *mapLoop) {
	g.saveHomes()
	g.emit(storeImm(l.code.off, 0))
	g.mapPtr(l.m, asm.R1)
	fn := asm.LoadImm(asm.R2, -1, asm.DWord).WithReference(l.name)
	fn.Src = asm.PseudoFunc
	g.emit(fn)
	g.emit(asm.Mov.Reg(asm.R3, asm.R10))
	g.emit(asm.Mov.Imm(asm.R4, 0))
	g.emit(asm.FnForEachMapElem.Call())
	g.loadHomes()

	// The exits are found when the body is compiled, which is later, so
	// that the labels used here are filled in then.
	g.emit(asm.LoadMem(asm.R1, asm.R10, l.code.off, asm.DWord))
	g.emit(asm.JNE.Imm(asm.R1, 0, l.name+".left"))
	which := 0
	if l.head.Succs[0] == l.done {
		which = 1
	}
	g.phiMoves(l.head, l.done, which)
	g.jump(l.done)
}

// eachBody compiles the body of l as a function of its own.
func (g *fgen) eachBody(l *mapLoop) {
	g.pos = l.next.Iter.Pos()
	g.e.funcs = append(g.e.funcs, rt.Func{Insn: len(g.e.insns), Name: l.name, Params: []rt.Param{
		{Name: "map", Pointer: true}, {Name: "key", Pointer: true}, {Name: "value", Pointer: true}, {Name: "frame", Pointer: true},
	}})
	g.e.label(l.name)
	g.emit(asm.Mov.Reg(asm.R9, asm.R4))
	g.cb = l
	g.loadHomes()
	// The entry: R2 points at its key and R3 at its value.
	if l.key != nil {
		g.load(l.key, asm.R2, 0)
	}
	if l.val != nil {
		if l.m.ValuePtr {
			g.emit(asm.StoreMem(asm.R10, g.loc(l.val).off, asm.R3, asm.DWord))
		} else {
			g.load(l.val, asm.R3, 0)
		}
	}
	entry := l.head.Succs[0]
	g.phiMoves(l.head, entry, 0)
	g.emit(asm.Ja.Label(g.blockLabel(entry)))

	var blocks []*ssa.BasicBlock
	for _, b := range g.f.Blocks {
		if l.body[b] {
			blocks = append(blocks, b)
		}
	}
	for i, b := range blocks {
		g.next = nil
		if i+1 < len(blocks) {
			g.next = blocks[i+1]
		}
		g.block(b)
	}

	// The ways out of the body. Each tidies up, says where to, and
	// returns to the helper.
	leave := func(label string, code int64, stop int32) {
		g.e.label(label)
		for _, r := range g.loops {
			if l.body[r.test] {
				g.loopDestroy(r)
			}
		}
		if code != 0 {
			g.emit(storeImm(l.code.off, code))
		}
		g.saveHomes()
		g.emit(asm.Mov.Imm(asm.R0, stop))
		g.emit(asm.Return())
	}
	// To the next entry: what the head block does on arrival is done
	// here, as the head is not passed again.
	g.e.label(l.name + ".again")
	g.phiArrive(l.head)
	leave(l.name+".next", 0, 0)
	for i := range l.exits {
		leave(fmt.Sprintf("%s.exit%d", l.name, i), int64(i+1), 1)
	}
	if l.usesRet {
		leave(l.name+".ret", stopReturn, 1)
	}
	if l.usesBad {
		leave(l.name+".bad", stopPanic, 1)
	}
	g.cb = nil
}

// eachLeft compiles what the surrounding function does when the body of l
// stopped the loop: R1 is the reason.
func (g *fgen) eachLeft(l *mapLoop) {
	g.e.label(l.name + ".left")
	for i, x := range l.exits {
		g.emit(asm.JEq.Imm(asm.R1, int32(i+1), g.blockLabel(x)))
	}
	if l.usesRet {
		ret := g.e.newLabel(g.name)
		g.emit(asm.JEq.Imm(asm.R1, stopReturn, ret))
		g.emit(asm.Ja.Label(g.panicLabel()))
		g.e.label(ret)
		g.deferPoint()
		g.ret(func() { g.emit(asm.LoadMem(asm.R0, asm.R10, l.ret.off, asm.DWord)) })
		return
	}
	g.emit(asm.Ja.Label(g.panicLabel()))
}

// stackSlice reports, as an error, that v is a slice of an array on the
// stack that the body of a map loop would have to store. The body works on
// the frame of the function around it through a pointer, and the verifier
// does not let a pointer to the stack be stored that way.
func (g *fgen) stackSlice(v ssa.Value) bool {
	if g.cb == nil || g.sk(v) != sMem || g.si.roots[v] != rootLocal {
		return false
	}
	g.errorf("a slice of an array of this function cannot be made or assigned in a range over a map; make it before the loop, and index it in the loop")
	return true
}

// bodyLabel is blockLabel for a jump out of the body of a map loop: to the
// code that returns to the helper.
func (g *fgen) bodyLabel(b *ssa.BasicBlock) (string, bool) {
	l := g.cb
	switch {
	case l == nil || l.body[b]:
		return "", false
	case b == l.head:
		return l.name + ".again", true
	}
	for i, x := range l.exits {
		if x == b {
			return fmt.Sprintf("%s.exit%d", l.name, i), true
		}
	}
	l.exits = append(l.exits, b)
	return fmt.Sprintf("%s.exit%d", l.name, len(l.exits)-1), true
}
