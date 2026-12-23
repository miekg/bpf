package compiler

import (
	"go/types"
	"sort"

	"github.com/cilium/ebpf/asm"
	"golang.org/x/tools/go/ssa"
)

// Register allocation
//
// Scalar values are candidates for the four callee-saved registers R6-R9,
// which keep their contents across helper calls and calls to other
// functions. Each candidate gets one live interval over the instructions in
// layout order, and a linear scan hands out the registers. Whatever does not
// fit stays in its stack slot.
//
// Positions are doubled: an instruction at index p reads its operands at 2p
// and writes its result at 2p+1, so a result may take over the register of
// an operand that dies in the same instruction.

type interval struct {
	v          ssa.Value
	start, end int
	uses       int
}

var homeRegs = []asm.Register{asm.R6, asm.R7, asm.R8, asm.R9}

// derives reports whether e is v, or an address computed from v.
func derives(e, v ssa.Value) bool {
	if e == v {
		return true
	}
	switch e := e.(type) {
	case *ssa.FieldAddr:
		return derives(e.X, v)
	case *ssa.IndexAddr:
		return derives(e.X, v) || derives(e.Index, v)
	case *ssa.SliceToArrayPointer:
		return derives(e.X, v)
	case *ssa.Extract:
		return derives(e.Tuple, v)
	}
	if x, ok := ptrCast(e); ok {
		return derives(x, v)
	}
	return false
}

func (g *fgen) allocRegs() {
	blocks := g.f.Blocks
	pos := map[ssa.Instruction]int{}
	bstart := map[*ssa.BasicBlock]int{}
	bend := map[*ssa.BasicBlock]int{}
	n := 0
	for _, b := range blocks {
		bstart[b] = n
		for _, ins := range b.Instrs {
			pos[ins] = n
			n++
		}
		bend[b] = n - 1
	}

	// Values that must be addressable (map keys, map values, channel
	// elements) are better off in memory.
	inMem := map[ssa.Value]bool{}
	for _, b := range blocks {
		for _, ins := range b.Instrs {
			switch ins := ins.(type) {
			case *ssa.Lookup:
				inMem[ins.Index] = true
			case *ssa.MapUpdate:
				inMem[ins.Key] = true
				if m, ok := ins.Map.Type().Underlying().(*types.Map); ok && !isPointer(m.Elem()) {
					inMem[ins.Value] = true
				}
			case *ssa.Send:
				inMem[ins.X] = true
			case *ssa.Select:
				for _, st := range ins.States {
					if st.Send != nil {
						inMem[st.Send] = true
					}
				}
			case *ssa.Call:
				if ins.Common().IsInvoke() {
					// The methods it can be differ in how they give
					// their result back: in memory suits them all.
					inMem[ins] = true
				}
				if b, ok := ins.Common().Value.(*ssa.Builtin); ok && b.Name() == "delete" {
					inMem[ins.Common().Args[1]] = true
				}
				// A result the callee stores through a pointer.
				if callee, _ := g.c.calleeOf(g.f, g.pk, ins.Common()); g.c.ours(callee) && g.c.resultPtr(g, callee) {
					inMem[ins] = true
				}
			}
		}
	}

	var ivs []*interval
	consider := func(v ssa.Value, defBlock *ssa.BasicBlock, defPos int) {
		if g.kindOf(v.Type()) != kScalar || inMem[v] || g.elide[v] || g.fused[v] {
			return
		}
		if len(g.each) > 0 && isPointer(v.Type()) {
			// The body of a map loop stores the registers in the frame
			// of this function when it is done, and a pointer to the
			// stack cannot be stored from there. See each.go.
			return
		}
		iv := &interval{v: v, start: defPos, end: defPos}
		mark := func(a, b int) {
			iv.start, iv.end = min(iv.start, a), max(iv.end, b)
		}
		seen := map[*ssa.BasicBlock]bool{}
		var liveOut func(b *ssa.BasicBlock)
		liveOut = func(b *ssa.BasicBlock) {
			if seen[b] {
				return
			}
			seen[b] = true
			if b == defBlock {
				mark(defPos, 2*bend[b]+1)
				return
			}
			mark(2*bstart[b], 2*bend[b]+1)
			for _, p := range b.Preds {
				liveOut(p)
			}
		}
		useAt := func(b *ssa.BasicBlock, p int) {
			iv.uses++
			if b == defBlock && p >= defPos {
				mark(defPos, p)
				return
			}
			mark(2*bstart[b], p)
			for _, pr := range b.Preds {
				liveOut(pr)
			}
		}
		if phi, ok := v.(*ssa.Phi); ok {
			// A phi is written at the end of every predecessor.
			for _, pr := range phi.Block().Preds {
				mark(2*bend[pr], 2*bend[pr])
			}
		}
		var sites []ssa.Instruction
		g.useSites(v, &sites)
		for _, s := range sites {
			if phi, ok := s.(*ssa.Phi); ok {
				for i, e := range phi.Edges {
					if derives(e, v) {
						pr := phi.Block().Preds[i]
						useAt(pr, 2*bend[pr])
					}
				}
				continue
			}
			useAt(s.Block(), 2*pos[s])
		}
		if iv.uses > 0 {
			ivs = append(ivs, iv)
		}
	}

	for _, p := range g.f.Params {
		consider(p, blocks[0], -1)
	}
	for _, b := range blocks {
		for _, ins := range b.Instrs {
			switch v := ins.(type) {
			case *ssa.Phi:
				consider(v, b, 2*bstart[b])
			case *ssa.Alloc, *ssa.FieldAddr, *ssa.IndexAddr, *ssa.Extract, *ssa.SliceToArrayPointer:
				// addresses are recomputed; tuple parts live in the tuple
			case ssa.Value:
				if _, ok := ptrCast(v); !ok {
					consider(v, b, 2*pos[ins]+1)
				}
			}
		}
	}

	// Linear scan. When the registers run out, the interval that ends last
	// goes to the stack.
	sort.SliceStable(ivs, func(i, j int) bool { return ivs[i].start < ivs[j].start })
	free := append([]asm.Register(nil), homeRegs...)
	if len(g.each) > 0 {
		free = append([]asm.Register(nil), eachRegs...)
	}
	var active []*interval
	for _, iv := range ivs {
		kept := active[:0]
		for _, a := range active {
			if a.end < iv.start {
				free = append(free, g.homes[a.v])
			} else {
				kept = append(kept, a)
			}
		}
		active = kept
		if len(free) > 0 {
			g.homes[iv.v] = free[len(free)-1]
			free = free[:len(free)-1]
			active = append(active, iv)
			continue
		}
		last := 0
		for i, a := range active {
			if a.end > active[last].end {
				last = i
			}
		}
		if active[last].end > iv.end {
			g.homes[iv.v] = g.homes[active[last].v]
			delete(g.homes, active[last].v)
			active[last] = iv
		}
	}
}
