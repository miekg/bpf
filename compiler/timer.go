package compiler

import (
	"go/token"
	"go/types"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/tools/go/ssa"

	"github.com/miekg/bpf/rt"
)

// time.AfterFunc is a timer of the kernel.
//
// A bpf_timer lives in a map value. Go's time.AfterFunc makes a timer out
// of nothing, which BPF code cannot, so the compiler makes a map of them:
// an array with one timer for every function that is given to
// time.AfterFunc. Setting the timer of a function that is already set sets
// it again; it does not make a second one.
//
// A timer has to be made, and told what to call, before it can be set. A
// program does that for all of its timers the first time it runs: its entry
// starts with a look at a flag in the data map, and a call of a function,
// emitted behind the program, that goes through them. Where
// time.AfterFunc is called there is then only the timer to find and to set.
// Telling a timer what to call there as well would be simpler, and does
// not work for the timer that everyone wants: the function that sets its
// own timer again. The verifier follows what a timer calls from the place
// where it is told, and would go round.
//
// The kernel calls a function of the program when a timer goes off, with
// the map, the key and the value. That function is three instructions that
// call the Go function and say the timer is done.

// TimerMap is the name of the map that holds the timers.
const TimerMap = "pkgtimers"

// isTimer reports whether t is time.Timer.
func isTimer(t types.Type) bool {
	n, ok := types.Unalias(t).(*types.Named)
	return ok && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "time" && n.Obj().Name() == "Timer"
}

// kernelTimer is how a time.Timer is described to the kernel: by the name
// and the size of its own timer. Go's happens to be as large.
func kernelTimer() btf.Type {
	u64 := &btf.Int{Name: "uint64", Size: 8, Encoding: btf.Unsigned}
	return &btf.Struct{Name: "bpf_timer", Size: 16, Members: []btf.Member{
		{Name: "opaque", Type: &btf.Array{Type: u64, Index: &btf.Int{Name: "uint32", Size: 4, Encoding: btf.Unsigned}, Nelems: 2}},
	}}
}

// usesTimers reports whether anything in the package calls time.AfterFunc.
func (c *compiler) usesTimers() bool {
	if c.anyTimers == nil {
		found := false
		var look func(fn *ssa.Function)
		look = func(fn *ssa.Function) {
			for _, b := range fn.Blocks {
				for _, ins := range b.Instrs {
					if call, ok := ins.(ssa.CallInstruction); ok {
						if callee := call.Common().StaticCallee(); callee != nil && callee.RelString(nil) == "time.AfterFunc" {
							found = true
						}
					}
				}
			}
			for _, lit := range fn.AnonFuncs {
				look(lit)
			}
		}
		for _, m := range c.spkg.Members {
			if fn, ok := m.(*ssa.Function); ok {
				look(fn)
			}
		}
		c.anyTimers = &found
	}
	return *c.anyTimers
}

// timerOf gives the function fn, which a program wants to set a timer for,
// its place in the map of timers. timer is the type time.Timer.
func (c *compiler) timerOf(fn *ssa.Function, timer types.Type) (*Map, uint32) {
	if c.timers == nil {
		value := types.NewStruct([]*types.Var{types.NewField(token.NoPos, c.pkg.Types, "timer", timer, false)}, nil)
		c.timers = &Map{Name: TimerMap, Type: ebpf.Array, Hidden: true, Key: types.Typ[types.Uint32], Value: value, KeySize: 4, ValueSize: 16}
		c.timerIndex = map[*ssa.Function]uint32{}
	}
	at, ok := c.timerIndex[fn]
	if !ok {
		at = c.timers.MaxEntries
		c.timerIndex[fn] = at
		c.timers.MaxEntries++
	}
	if !slices.Contains(c.progTimers, fn) {
		c.progTimers = append(c.progTimers, fn)
	}
	return c.timers, at
}

// timerEntry is what the entry of a program starts with: the timers are
// made the first time it runs.
func (g *fgen) timerEntry() {
	if !g.entry || !g.c.usesTimers() {
		return
	}
	// The flag, a word of the data map.
	for len(g.c.data)%8 != 0 {
		g.c.data = append(g.c.data, 0)
	}
	g.c.timerFlag = int64(len(g.c.data))
	g.c.data = append(g.c.data, make([]byte, 8)...)
	done := g.e.newLabel(g.name)
	g.emit(asm.LoadMapValue(asm.R0, 0, uint32(g.c.timerFlag)).WithReference(DataMap))
	g.emit(asm.LoadMem(asm.R0, asm.R0, 0, asm.DWord))
	g.emit(asm.JNE.Imm(asm.R0, 0, done))
	g.emit(asm.Call.Label(g.name + ".timers"))
	g.e.label(done)
}

// timerSetup emits, behind the program entry, the function that makes its
// timers, and the functions the kernel calls for them.
func (c *compiler) timerSetup(e *emitter, entry string, pos token.Pos) {
	if !c.usesTimers() {
		return
	}
	// Every function needs a line of the source to its name: these get
	// the one of the program.
	emit := func(ins asm.Instruction) { e.cur = pos; e.emit(ins) }
	e.funcs = append(e.funcs, rt.Func{Insn: len(e.insns), Name: entry + ".timers"})
	e.label(entry + ".timers")
	for _, fn := range c.progTimers {
		next := e.newLabel(entry)
		emit(storeImm(-8, int64(c.timerIndex[fn])))
		emit(asm.LoadMapPtr(asm.R1, 0).WithReference(TimerMap))
		emit(asm.Mov.Reg(asm.R2, asm.R10))
		emit(asm.Add.Imm(asm.R2, -8))
		emit(asm.FnMapLookupElem.Call())
		emit(asm.JEq.Imm(asm.R0, 0, next)) // never: it is an array
		emit(asm.StoreMem(asm.R10, -16, asm.R0, asm.DWord))
		emit(asm.Mov.Reg(asm.R1, asm.R0))
		emit(asm.LoadMapPtr(asm.R2, 0).WithReference(TimerMap))
		emit(asm.Mov.Imm(asm.R3, 1)) // CLOCK_MONOTONIC
		emit(asm.FnTimerInit.Call())
		emit(asm.LoadMem(asm.R1, asm.R10, -16, asm.DWord))
		call := asm.LoadImm(asm.R2, -1, asm.DWord).WithReference(timerName(entry, fn))
		call.Src = asm.PseudoFunc
		emit(call)
		emit(asm.FnTimerSetCallback.Call())
		e.label(next)
	}
	emit(asm.LoadMapValue(asm.R1, 0, uint32(c.timerFlag)).WithReference(DataMap))
	emit(asm.Instruction{OpCode: asm.StoreImmOp(asm.DWord), Dst: asm.R1, Constant: 1})
	emit(asm.Mov.Imm(asm.R0, 0))
	emit(asm.Return())
	for _, fn := range c.progTimers {
		e.funcs = append(e.funcs, rt.Func{Insn: len(e.insns), Name: timerName(entry, fn), Params: []rt.Param{
			{Name: "map", Pointer: true}, {Name: "key", Pointer: true}, {Name: "value", Pointer: true},
		}})
		e.label(timerName(entry, fn))
		emit(asm.Call.Label(variantName(fn, "")))
		emit(asm.Mov.Imm(asm.R0, 0)) // a panic in it ends it, and no more
		emit(asm.Return())
	}
}

// timerName is the name of the function the kernel calls for the timer of
// fn in the program entry.
func timerName(entry string, fn *ssa.Function) string {
	return entry + ".timer." + variantName(fn, "")
}

// afterFunc compiles t := time.AfterFunc(d, f): the timer of f is found and
// set.
func afterFunc(g *fgen, v *ssa.Call, args []ssa.Value) {
	switch g.c.progType {
	case ebpf.Kprobe, ebpf.TracePoint, ebpf.PerfEvent, ebpf.RawTracepoint:
		g.errorf("time.AfterFunc does not work in a %s program: the kernel has no timers for the tracing kinds (kprobe, tracepoint, raw_tracepoint, perf_event)", g.c.progType)
		return
	}
	if g.cb != nil {
		g.errorf("time.AfterFunc cannot be called in a range over a map")
		return
	}
	fn, ok := args[1].(*ssa.Function)
	if !ok || fn.Pkg != g.c.spkg || len(fn.Blocks) == 0 || len(fn.FreeVars) > 0 {
		g.errorf("time.AfterFunc takes a function of this package, or a function literal that uses no variables of the function around it: it runs when that function is long gone")
		return
	}
	if g.c.recovers(fn) || g.c.globalFn[fn] {
		g.errorf("the function of time.AfterFunc cannot call recover itself, nor be //bpf:global")
		return
	}
	m, at := g.c.timerOf(fn, v.Type().Underlying().(*types.Pointer).Elem())
	g.callees = append(g.callees, target{fn, ""})

	key := g.temp(8)
	// A time that is past is now.
	g.reg(args[0], asm.R1)
	soon := g.e.newLabel(g.name)
	g.emit(asm.JSGE.Imm(asm.R1, 0, soon))
	g.emit(asm.Mov.Imm(asm.R1, 0))
	g.e.label(soon)
	dur := g.temp(8)
	g.st(dur, asm.R1)
	g.emit(storeImm(key.off, int64(at)))
	g.mapPtr(m, asm.R1)
	g.emit(asm.Mov.Reg(asm.R2, asm.R10))
	g.emit(asm.Add.Imm(asm.R2, int32(key.off)))
	g.emit(asm.FnMapLookupElem.Call())
	g.emit(asm.JEq.Imm(asm.R0, 0, g.panicLabel())) // never: it is an array
	timer := g.temp(8)
	g.st(timer, asm.R0)
	g.emit(asm.Mov.Reg(asm.R1, asm.R0))
	g.ld(asm.R2, dur)
	g.emit(asm.Mov.Imm(asm.R3, 0))
	g.emit(asm.FnTimerStart.Call())
	g.ld(asm.R0, timer)
	g.set(v, asm.R0)
}

// timerFunc returns the function of the timer t, which has to be what
// time.AfterFunc gave in this function: stopping a timer makes the kernel
// forget what it calls, and it has to be told again.
func (g *fgen) timerFunc(t ssa.Value) *ssa.Function {
	if call, ok := t.(*ssa.Call); ok {
		if callee := call.Common().StaticCallee(); callee != nil && callee.RelString(nil) == "time.AfterFunc" {
			if fn, ok := call.Common().Args[1].(*ssa.Function); ok {
				if fn == g.f {
					g.errorf("a function cannot stop or reset the timer that calls it; to go off again it calls time.AfterFunc with itself")
					return nil
				}
				return fn
			}
		}
	}
	g.errorf("Stop and Reset work on a timer in the function that got it from time.AfterFunc, as in t := time.AfterFunc(d, f); t.Stop()")
	return nil
}

// timerCancel stops the timer t, of the function fn, and leaves in R0
// whether that stopped it. The kernel then no longer knows what the timer
// calls, so it is told again.
func (g *fgen) timerCancel(t ssa.Value, fn *ssa.Function) {
	was := g.temp(8)
	g.reg(t, asm.R1)
	g.emit(asm.JEq.Imm(asm.R1, 0, g.panicLabel()))
	g.emit(asm.FnTimerCancel.Call())
	g.wasOne()
	g.st(was, asm.R0)
	g.reg(t, asm.R1)
	call := asm.LoadImm(asm.R2, -1, asm.DWord).WithReference(timerName(g.c.progName, fn))
	call.Src = asm.PseudoFunc
	g.emit(call)
	g.emit(asm.FnTimerSetCallback.Call())
	g.ld(asm.R0, was)
}

// timerStop compiles t.Stop(): whether that stopped it.
func timerStop(g *fgen, v *ssa.Call, args []ssa.Value) {
	fn := g.timerFunc(args[0])
	if fn == nil {
		return
	}
	g.timerCancel(args[0], fn)
	g.set(v, asm.R0)
}

// timerReset compiles t.Reset(d): the timer set again, and whether it was
// still to go off. That is what stopping it first tells.
func timerReset(g *fgen, v *ssa.Call, args []ssa.Value) {
	fn := g.timerFunc(args[0])
	if fn == nil {
		return
	}
	dur, was := g.temp(8), g.temp(8)
	g.reg(args[1], asm.R1)
	soon := g.e.newLabel(g.name)
	g.emit(asm.JSGE.Imm(asm.R1, 0, soon))
	g.emit(asm.Mov.Imm(asm.R1, 0))
	g.e.label(soon)
	g.st(dur, asm.R1)
	g.timerCancel(args[0], fn)
	g.st(was, asm.R0)
	g.reg(args[0], asm.R1)
	g.ld(asm.R2, dur)
	g.emit(asm.Mov.Imm(asm.R3, 0))
	g.emit(asm.FnTimerStart.Call())
	g.ld(asm.R0, was)
	g.set(v, asm.R0)
}

// wasOne turns R0 into 1 if it is 1 and into 0 otherwise.
func (g *fgen) wasOne() {
	yes := g.e.newLabel(g.name)
	g.emit(asm.Mov.Reg(asm.R1, asm.R0))
	g.emit(asm.Mov.Imm(asm.R0, 1))
	g.emit(asm.JEq.Imm(asm.R1, 1, yes))
	g.emit(asm.Mov.Imm(asm.R0, 0))
	g.e.label(yes)
}

func init() {
	intrinsics["time.AfterFunc"] = afterFunc
	intrinsics["(*time.Timer).Stop"] = timerStop
	intrinsics["(*time.Timer).Reset"] = timerReset
}
