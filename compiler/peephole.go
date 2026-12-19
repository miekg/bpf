package compiler

import (
	"maps"
	"os"

	"github.com/cilium/ebpf/asm"
)

// Loads the code generator did not have to emit
//
// Code is generated one SSA instruction at a time, and each one fetches what
// it needs from the frame: the packet pointer for every access to the
// packet, the end of the packet for every bounds check, a value that was
// stored the instruction before. Often a register still has it.
//
// forward goes over the finished code of a function and follows what is
// known of each 8-byte slot of the frame: which registers hold its value,
// and whether that value is a known number. A register comes to hold a slot
// by being stored to it or loaded from it, and by being copied from a
// register that does. Then
//
//   - a load of a slot into a register that already holds it is removed;
//   - a load of a slot that another register holds becomes a move, and a
//     load of a slot with a known number a load of that number: both cost
//     the processor less, and the verifier nothing.
//
// What is known is given up wherever it could be wrong:
//
//   - for a register, when it is written;
//   - for a slot, when it or a part of it is written through the frame
//     pointer;
//   - for every slot, when something is written through any other pointer
//     (it could point into the frame), and at every call (a helper can be
//     handed such a pointer; the callee-saved registers survive a call, but
//     what they were a copy of may not).
//
// At a label, code arrives from several places. If all of them are jumps
// from further up, they have been seen, and what is known at the label is
// what is known at every one of them (and at the instruction before it, if
// that one falls through). A label that is jumped back to, the top of a
// loop, starts from nothing: what comes around is not known yet. So does
// the start of a function, and of the body of a map loop, which runs on
// another function's frame through another register and is left alone
// entirely by the rule about other pointers.

// slotFact is what is known of one slot of the frame.
type slotFact struct {
	regs   uint16 // the registers that hold its value, one bit each
	isImm  bool
	number int64
}

type slotFacts map[int16]slotFact

func bit(r asm.Register) uint16 { return 1 << r }

// written records that register r has a new value.
func (f slotFacts) written(r asm.Register) {
	for off, s := range f {
		if s.regs&bit(r) != 0 {
			s.regs &^= bit(r)
			if s.regs == 0 && !s.isImm {
				delete(f, off)
			} else {
				f[off] = s
			}
		}
	}
}

// meet keeps of f what g knows as well.
func (f slotFacts) meet(g slotFacts) {
	for off, s := range f {
		t, ok := g[off]
		if !ok {
			delete(f, off)
			continue
		}
		s.regs &= t.regs
		s.isImm = s.isImm && t.isImm && s.number == t.number
		if s.regs == 0 && !s.isImm {
			delete(f, off)
		} else {
			f[off] = s
		}
	}
}

func isJump(ins asm.Instruction) bool {
	switch ins.OpCode.Class() {
	case asm.JumpClass, asm.Jump32Class:
		op := ins.OpCode.JumpOp()
		return op != asm.Call && op != asm.Exit
	}
	return false
}

// noForward turns the pass off, to compare the code with and without it.
var noForward = os.Getenv("GO2BPF_NOFORWARD") != ""

// forward improves the code from instruction start on, which is one
// function.
func (e *emitter) forward(start int) {
	if noForward || start >= len(e.insns) {
		return
	}
	canon := func(l string) string {
		if c, ok := e.alias[l]; ok {
			return c
		}
		return l
	}
	// Where the labels are, and which are jumped back to or are the start
	// of something that is called.
	at := map[string]int{}
	for i := start; i < len(e.insns); i++ {
		if s := e.insns[i].Symbol(); s != "" {
			at[s] = i
		}
	}
	fresh := map[string]bool{}
	for i := start; i < len(e.insns); i++ {
		ref := canon(e.insns[i].Reference())
		if ref == "" {
			continue
		}
		if p, ok := at[ref]; ok && (!isJump(e.insns[i]) || p <= i) {
			fresh[ref] = true
		}
	}

	facts := slotFacts{}
	arrive := map[string][]slotFacts{} // what is known at the jumps to a label
	falls := false                     // whether the instruction before can fall through
	drop := map[int]bool{}
	for i := start; i < len(e.insns); i++ {
		ins := e.insns[i]
		if s := ins.Symbol(); s != "" {
			var known slotFacts
			if !fresh[s] && i > start {
				if falls {
					known = facts
				}
				for _, a := range arrive[s] {
					if known == nil {
						known = a
					} else {
						known.meet(a)
					}
				}
			}
			if known == nil {
				known = slotFacts{}
			}
			facts = known
		}

		op := ins.OpCode
		switch op.Class() {
		case asm.LdXClass:
			if ins.Src != asm.R10 || op.Size() != asm.DWord || op.Mode() != asm.MemMode {
				facts.written(ins.Dst)
				break
			}
			s := facts[ins.Offset]
			if s.regs&bit(ins.Dst) != 0 && ins.Symbol() == "" {
				drop[i] = true
				break
			}
			repl := ins
			switch {
			case s.regs != 0:
				for r := asm.R0; r <= asm.R9; r++ {
					if s.regs&bit(r) != 0 {
						repl = asm.Mov.Reg(ins.Dst, r)
						break
					}
				}
			case s.isImm && s.number == int64(int32(s.number)):
				repl = asm.Mov.Imm(ins.Dst, int32(s.number))
			}
			if repl.OpCode != ins.OpCode {
				if sym := ins.Symbol(); sym != "" {
					repl = repl.WithSymbol(sym)
				}
				e.insns[i] = repl
			}
			facts.written(ins.Dst)
			s = facts[ins.Offset]
			s.regs |= bit(ins.Dst)
			facts[ins.Offset] = s

		case asm.LdClass:
			if !op.IsDWordLoad() {
				clear(facts) // the packet loads of classic BPF use R0 to R5
				break
			}
			facts.written(ins.Dst)

		case asm.ALUClass, asm.ALU64Class:
			if op.ALUOp() == asm.Mov && op.Class() == asm.ALU64Class && op.Source() == asm.RegSource && ins.Offset == 0 {
				// A copy holds what the original holds.
				facts.written(ins.Dst)
				for off, s := range facts {
					if s.regs&bit(ins.Src) != 0 {
						s.regs |= bit(ins.Dst)
						facts[off] = s
					}
				}
				break
			}
			facts.written(ins.Dst)

		case asm.StClass, asm.StXClass:
			if ins.Dst != asm.R10 || op.Mode() != asm.MemMode {
				// Through another pointer, or an atomic operation,
				// which can write registers as well.
				clear(facts)
				break
			}
			lo, hi := int(ins.Offset), int(ins.Offset)+op.Size().Sizeof()
			for off := range facts {
				if int(off) < hi && int(off)+8 > lo {
					delete(facts, off)
				}
			}
			if op.Size() == asm.DWord {
				if op.Class() == asm.StXClass {
					facts[ins.Offset] = slotFact{regs: bit(ins.Src)}
				} else {
					facts[ins.Offset] = slotFact{isImm: true, number: ins.Constant}
				}
			}

		case asm.JumpClass, asm.Jump32Class:
			switch op.JumpOp() {
			case asm.Call:
				clear(facts)
			case asm.Exit:
			default:
				if ref := canon(ins.Reference()); ref != "" {
					arrive[ref] = append(arrive[ref], maps.Clone(facts))
				}
			}
		}
		falls = true
		if c := op.Class(); c == asm.JumpClass || c == asm.Jump32Class {
			falls = op.JumpOp() != asm.Exit && op.JumpOp() != asm.Ja
		}
	}
	if len(drop) == 0 {
		return
	}

	e.remove(start, drop)
}

// remove takes instructions out of the code from start on, and renumbers
// what points at instructions.
func (e *emitter) remove(start int, drop map[int]bool) {
	moved := make([]int, len(e.insns)+1)
	n := start
	for i := start; i < len(e.insns); i++ {
		moved[i] = n
		if !drop[i] {
			e.insns[n], e.pos[n] = e.insns[i], e.pos[i]
			n++
		}
	}
	e.insns, e.pos = e.insns[:n], e.pos[:n]
	for i := range e.relos {
		if e.relos[i].Insn >= start {
			e.relos[i].Insn = moved[e.relos[i].Insn]
		}
	}
	for i := range e.funcs {
		if e.funcs[i].Insn >= start {
			e.funcs[i].Insn = moved[e.funcs[i].Insn]
		}
	}
}
