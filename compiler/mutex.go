package compiler

import (
	"fmt"
	"go/types"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/tools/go/ssa"
)

// sync.Mutex in a map value is the kernel's bpf_spin_lock.

// isMutex reports whether t is sync.Mutex.
func isMutex(t types.Type) bool {
	n, ok := types.Unalias(t).(*types.Named)
	return ok && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "sync" && n.Obj().Name() == "Mutex"
}

// hasMutex reports whether a value of type t has a sync.Mutex in it.
func hasMutex(t types.Type) bool {
	if isMutex(t) {
		return true
	}
	switch u := t.Underlying().(type) {
	case *types.Array:
		return hasMutex(u.Elem())
	case *types.Struct:
		for i := range u.NumFields() {
			if hasMutex(u.Field(i).Type()) {
				return true
			}
		}
	}
	return false
}

// spinLock is how a sync.Mutex is described to the kernel: by the name and
// the size of its own lock, which is what makes it one. Go's mutex is twice
// as large; the other half is a gap in the struct it is in.
func spinLock() btf.Type {
	return &btf.Struct{Name: "bpf_spin_lock", Size: 4, Members: []btf.Member{
		{Name: "val", Type: &btf.Int{Name: "uint32", Size: 4, Encoding: btf.Unsigned}},
	}}
}

const (
	mutexLock   = "(*sync.Mutex).Lock"
	mutexUnlock = "(*sync.Mutex).Unlock"
)

// lockSite is one call of Lock.
type lockSite struct {
	call     *ssa.Call
	slot     loc    // where the address of the lock is kept
	label    string // where a panic goes while it is held
	stub     bool   // something does
	deferred bool   // given back by a deferred Unlock: the panic exit runs it
	told     bool   // an error about a call was reported
}

// mutexCallee returns which of Lock and Unlock ins calls, or "".
func mutexCallee(ins ssa.Instruction) string {
	var com *ssa.CallCommon
	switch ins := ins.(type) {
	case *ssa.Call:
		com = ins.Common()
	case *ssa.Defer:
		com = ins.Common()
	default:
		return ""
	}
	if callee := com.StaticCallee(); callee != nil {
		if key := callee.RelString(nil); key == mutexLock || key == mutexUnlock {
			return key
		}
	}
	return ""
}

// findLocks works out which instructions run with a lock held: what follows
// a Lock up to the Unlock on every path. The kernel wants the lock given
// back before the program ends and lets it call nothing while it is held, so
//
//   - a return under the lock is an error, unless an Unlock was deferred;
//   - a call under it is an error (see emit);
//   - a panic under it goes by way of an Unlock (see unlockStubs), or runs
//     the deferred one.
func (g *fgen) findLocks() {
	deferred := false
	for _, b := range g.f.Blocks {
		for _, ins := range b.Instrs {
			if _, isDefer := ins.(*ssa.Defer); isDefer && mutexCallee(ins) == mutexUnlock {
				deferred = true
			}
		}
	}
	for _, b := range g.f.Blocks {
		for i, ins := range b.Instrs {
			call, ok := ins.(*ssa.Call)
			if !ok || mutexCallee(ins) != mutexLock {
				continue
			}
			l := &lockSite{call: call, deferred: deferred}
			l.label = fmt.Sprintf("%s.unlock%d", g.name, len(g.locks))
			g.locks = append(g.locks, l)
			if g.held == nil {
				g.held = map[ssa.Instruction]*lockSite{}
			}
			// What follows, block by block.
			type from struct {
				b *ssa.BasicBlock
				i int
			}
			work, seen := []from{{b, i + 1}}, map[*ssa.BasicBlock]bool{}
			for len(work) > 0 {
				at := work[len(work)-1]
				work = work[:len(work)-1]
				open := true
				for _, x := range at.b.Instrs[at.i:] {
					if _, isCall := x.(*ssa.Call); isCall && mutexCallee(x) == mutexUnlock {
						open = false
						break
					}
					if _, isRun := x.(*ssa.RunDefers); isRun && deferred {
						open = false
						break
					}
					switch x.(type) {
					case *ssa.Return:
						g.c.errorf(x.Pos(), "this return leaves a sync.Mutex locked: unlock it first, or defer the Unlock")
					case *ssa.Call:
						if mutexCallee(x) == mutexLock {
							g.c.errorf(x.Pos(), "a second sync.Mutex is locked while one is held, which the kernel does not allow")
						}
					}
					if other := g.held[x]; other != nil && other != l {
						continue // reported above, where the second Lock is
					}
					g.held[x] = l
				}
				if open {
					for _, next := range at.b.Succs {
						if !seen[next] {
							seen[next] = true
							work = append(work, from{next, 0})
						}
					}
				}
			}
		}
	}
	for _, l := range g.locks {
		l.slot = g.alloc(8)
	}
}

// unlockStubs emits where a panic under a lock goes: the lock is given back
// and the panic goes on.
func (g *fgen) unlockStubs() {
	for _, l := range g.locks {
		if !l.stub {
			continue
		}
		g.e.label(l.label)
		g.emit(asm.LoadMem(asm.R1, asm.R10, l.slot.off, asm.DWord))
		g.emit(asm.FnSpinUnlock.Call())
		g.emit(asm.Ja.Label(g.panicLabel()))
	}
}

// mutexCall compiles mu.Lock() and mu.Unlock(). The address of the lock is
// kept for unlockStubs.
func mutexCall(fn asm.BuiltinFunc) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		if g.cb != nil {
			g.errorf("a sync.Mutex cannot be locked in a range over a map")
			return
		}
		if a := g.addrOf(args[0]); a.kind == aFrame || a.kind == aGlobal {
			g.errorf("a sync.Mutex only works in the value of a map, reached through the pointer a lookup gives: the kernel has no lock for a variable")
			return
		}
		g.reg(args[0], asm.R1)
		if fn == asm.FnSpinLock {
			for _, l := range g.locks {
				if l.call == v {
					g.emit(asm.StoreMem(asm.R10, l.slot.off, asm.R1, asm.DWord))
				}
			}
		}
		g.emit(fn.Call())
	}
}

func init() {
	intrinsics[mutexLock] = mutexCall(asm.FnSpinLock)
	intrinsics[mutexUnlock] = mutexCall(asm.FnSpinUnlock)
}
