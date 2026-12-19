package compiler

import "github.com/cilium/ebpf/asm"

// Moves that were not needed
//
// The code generator computes a value in whichever register is free and then
// moves it to where it is to live, or moves a value to a scratch register
// only to use it there once. copies takes such moves out of the finished
// code of a function, in two ways.
//
// Forward: after rA = rB, as long as neither register changes, rA can be
// read as rB. If every use of rA up to the point where it is dead can be
// rewritten so, the move goes.
//
//	r1 = r5                      *(u64 *)(r10 - 80) = r5
//	*(u64 *)(r10 - 80) = r1
//
// Backward: if rH = rT is the last use of rT, and rT was computed just
// before in a straight line of code that does not touch rH, that code can
// compute in rH to begin with.
//
//	r0 = r3                      r9 = r3
//	r0 <<= 0                     r9 <<= 0
//	r9 = r0
//
// Both only rename registers, in code without a label or a jump in it, so
// the verifier sees the same values with the same relations between them:
// in particular no register becomes a copy of another that was not one
// before, which the code generator in places takes care to avoid.
//
// Whether a register is dead comes from a liveness analysis of the whole
// function, over its instructions.

const (
	allRegs    = 1<<10 - 1                                                 // R0 to R9
	callerRegs = 1<<asm.R1 | 1<<asm.R2 | 1<<asm.R3 | 1<<asm.R4 | 1<<asm.R5 // what a call takes, and loses
)

// operands says how an instruction uses registers.
type operands struct {
	use    uint16 // registers it reads
	def    uint16 // registers it certainly writes
	mayDef uint16 // registers it may write
	srcReg bool   // the Src field is a register that is read
	dstUse bool   // the Dst field is a register that is read
	dstDef bool   // the Dst field is a register that is written
	hidden uint16 // registers it reads without naming them
	flow   bool   // a jump, a call or the end: control does not just go on
}

func operandsOf(ins asm.Instruction) operands {
	var o operands
	op := ins.OpCode
	switch op.Class() {
	case asm.ALUClass, asm.ALU64Class:
		o.dstDef = true
		switch op.ALUOp() {
		case asm.Mov:
			o.srcReg = op.Source() == asm.RegSource
		case asm.Neg, asm.Swap:
			o.dstUse = true
		default:
			o.dstUse = true
			o.srcReg = op.Source() == asm.RegSource
		}
	case asm.LdXClass:
		o.dstDef, o.srcReg = true, true
	case asm.LdClass:
		if op.IsDWordLoad() {
			o.dstDef = true
		} else {
			// The packet loads of classic BPF.
			o.hidden, o.mayDef = allRegs, 1<<asm.R0|callerRegs
		}
	case asm.StClass:
		o.dstUse = true
	case asm.StXClass:
		o.dstUse, o.srcReg = true, true
		if op.Mode() != asm.MemMode {
			// An atomic operation; some read and write R0 or the source.
			o.hidden = 1 << asm.R0
			o.mayDef = 1<<asm.R0 | bit(ins.Src)
		}
	case asm.JumpClass, asm.Jump32Class:
		o.flow = true
		switch op.JumpOp() {
		case asm.Exit:
			o.hidden = 1 << asm.R0
		case asm.Call:
			o.hidden = callerRegs
			o.def = 1<<asm.R0 | callerRegs
		case asm.Ja:
		default:
			o.dstUse = true
			o.srcReg = op.Source() == asm.RegSource
		}
	}
	o.use = o.hidden
	if o.srcReg {
		o.use |= bit(ins.Src)
	}
	if o.dstUse {
		o.use |= bit(ins.Dst)
	}
	if o.dstDef {
		o.def |= bit(ins.Dst)
	}
	o.mayDef |= o.def
	o.use &= allRegs // the frame pointer is always there
	o.def &= allRegs
	return o
}

// isCopy reports whether ins is a plain rA = rB.
func isCopy(ins asm.Instruction) bool {
	op := ins.OpCode
	return op.Class() == asm.ALU64Class && op.ALUOp() == asm.Mov && op.Source() == asm.RegSource &&
		ins.Offset == 0 && ins.Dst != ins.Src && ins.Dst != asm.R10
}

// liveOut computes, for the instructions from start on, which registers are
// read later on some path before they are written.
func (e *emitter) liveOut(start int) []uint16 {
	n := len(e.insns) - start
	at := map[string]int{}
	for i := range n {
		if s := e.insns[start+i].Symbol(); s != "" {
			at[s] = i
		}
	}
	ops := make([]operands, n)
	target := make([]int, n) // where a jump goes, or -1
	for i := range n {
		ins := e.insns[start+i]
		ops[i] = operandsOf(ins)
		target[i] = -1
		if isJump(ins) {
			ref := ins.Reference()
			if c, ok := e.alias[ref]; ok {
				ref = c
			}
			if t, ok := at[ref]; ok {
				target[i] = t
			} else {
				ops[i].use = allRegs // out of sight: assume the worst
			}
		}
	}
	in, out := make([]uint16, n+1), make([]uint16, n)
	for changed := true; changed; {
		changed = false
		for i := n - 1; i >= 0; i-- {
			var o uint16
			ins := e.insns[start+i]
			falls := true
			if c := ins.OpCode.Class(); c == asm.JumpClass || c == asm.Jump32Class {
				falls = ins.OpCode.JumpOp() != asm.Exit && ins.OpCode.JumpOp() != asm.Ja
			}
			if falls {
				o |= in[i+1]
			}
			if target[i] >= 0 {
				o |= in[target[i]]
			}
			if v := ops[i].use | o&^ops[i].def; o != out[i] || v != in[i] {
				out[i], in[i], changed = o, v, true
			}
		}
	}
	return out
}

// copies removes moves from the code from instruction start on, which is
// one function.
func (e *emitter) copies(start int) {
	if noForward {
		return
	}
	// One at a time: a change shifts what is live where.
	for from := start; ; {
		live := e.liveOut(start)
		i, drop := e.oneCopy(start, from, live)
		if i < 0 {
			return
		}
		e.remove(start, map[int]bool{drop: true})
		from = max(start, i-1)
	}
}

// oneCopy finds the first move at or after from that can go, rewrites the
// code around it, and returns where it looked last and the instruction to
// remove; -1 when there is none.
func (e *emitter) oneCopy(start, from int, live []uint16) (int, int) {
	for m := from; m < len(e.insns); m++ {
		ins := e.insns[m]
		if !isCopy(ins) || ins.Symbol() != "" {
			continue
		}
		if e.copyForward(start, m, live) || e.copyBackward(start, m, live) {
			return m, m
		}
	}
	return -1, -1
}

// copyForward tries to have the readers of the copy made at m read the
// original.
func (e *emitter) copyForward(start, m int, live []uint16) bool {
	a, b := e.insns[m].Dst, e.insns[m].Src
	var uses []int
	ok := false
scan:
	for k := m + 1; k < len(e.insns); k++ {
		ins := e.insns[k]
		if ins.Symbol() != "" {
			// Other code arrives here; the copy must be dead by now.
			ok = live[k-1-start]&bit(a) == 0
			break
		}
		o := operandsOf(ins)
		if o.hidden&bit(a) != 0 {
			break // read without being named: cannot be renamed
		}
		reads := o.srcReg && ins.Src == a || o.dstUse && ins.Dst == a
		writes := o.mayDef&bit(a) != 0
		switch {
		case reads && o.dstUse && ins.Dst == a && o.dstDef:
			break scan // a += 1: the copy becomes a value of its own
		case reads && writes && !(o.dstDef && ins.Dst == a):
			break scan // written in some other way while it is read
		}
		if reads {
			uses = append(uses, k)
		}
		if writes {
			ok = true // from here on a is something else
			break
		}
		if o.mayDef&bit(b) != 0 || o.flow {
			// The original changes, or control leaves: no reader of
			// the copy may be left.
			ok = live[k-start]&bit(a) == 0
			break
		}
		if k == len(e.insns)-1 {
			ok = true
		}
	}
	if !ok {
		return false
	}
	for _, k := range uses {
		ins := e.insns[k]
		o := operandsOf(ins)
		if o.srcReg && ins.Src == a {
			ins.Src = b
		}
		if o.dstUse && ins.Dst == a {
			ins.Dst = b
		}
		e.insns[k] = ins
	}
	return true
}

// copyBackward tries to have the code that computed the source of the move
// at m compute it in the destination.
func (e *emitter) copyBackward(start, m int, live []uint16) bool {
	h, t := e.insns[m].Dst, e.insns[m].Src
	if t == asm.R10 || live[m-start]&bit(t) != 0 {
		return false
	}
	for k := m - 1; k >= start; k-- {
		ins := e.insns[k]
		o := operandsOf(ins)
		if o.flow || o.hidden&bit(t) != 0 || (o.use|o.mayDef)&bit(h) != 0 {
			return false
		}
		named := o.dstDef && ins.Dst == t
		if o.mayDef&bit(t) != 0 && !named {
			return false // written without being named
		}
		if named && !o.dstUse && !(o.srcReg && ins.Src == t) {
			// Where the value starts: rename from here to the move.
			for j := k; j < m; j++ {
				ins := e.insns[j]
				o := operandsOf(ins)
				if (o.dstDef || o.dstUse) && ins.Dst == t {
					ins.Dst = h
				}
				if o.srcReg && ins.Src == t {
					ins.Src = h
				}
				e.insns[j] = ins
			}
			return true
		}
		if ins.Symbol() != "" {
			return false // other code arrives in the middle
		}
	}
	return false
}
