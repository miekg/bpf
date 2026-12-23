package bad

import "github.com/miekg/bpf"

func fnA(x uint32) uint32 { return x }
func fnB(x uint32) uint32 { return x + 1 }

func fnApply(x uint32, f func(uint32) uint32) uint32 { return f(x) }
func fnPick() func(uint32) uint32                    { return fnA }

type fnHolder struct{ f func(uint32) uint32 }

// Funcs: functions that are not known where they are used.
//
//bpf:xdp
func Funcs(ctx *bpf.XDP) uint32 {
	f := fnA
	if len(ctx.Packet()) > 10 {
		f = fnB
	}
	sum := fnApply(1, f)        // one of two
	sum += fnApply(2, fnPick()) // what a function returns
	s := fnHolder{fnA}
	sum += s.f(3) // out of a struct
	g := fnA
	h := func() { g = fnB } // a variable that is set twice
	h()
	return sum + fnApply(5, g)
}
