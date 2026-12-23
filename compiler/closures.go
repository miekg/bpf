package compiler

import "golang.org/x/tools/go/ssa"

// A function literal that uses variables of the function around it is a
// closure in Go: a function together with the variables it captured, which
// can outlive the call that made it. BPF has no heap for those variables to
// live on and no way to call a function that is only known at run time.
//
// What works is the closure that does not go anywhere: one that is called,
// or deferred, in the function that makes it. Its variables stay where they
// are, in that function's frame, and the literal is compiled as an ordinary
// function with one more parameter per variable: a pointer to it.
//
// go/ssa has done most of this already. A captured variable is an Alloc,
// read and written through its address everywhere; the literal is a
// function whose FreeVars are those addresses; and where the literal is
// written there is a MakeClosure with the addresses as its Bindings. So a
// call of a closure passes the bindings after the arguments (callArgs), and
// the function takes its free variables after its parameters (fgen.run).
//
// A literal that is passed to another function takes its variables along
// the same way: see funcvals.go.
//
// A literal inside a literal works the same way: the inner one's bindings
// are free variables of the outer one, pointers it was given itself.

// closure compiles the function literal itself, which is nothing: it only
// checks that all that is done with it is calling it, or passing it to a
// function that does (funcvals.go).
func (g *fgen) closure(v *ssa.MakeClosure) {
	if !callsOnly(v) {
		g.errorf("a function literal that uses variables of the function around it can only be called, deferred or passed to a function in BPF: it cannot be stored or returned")
	}
}

// callsOnly reports whether the function value v is only called and passed
// on.
func callsOnly(v ssa.Value) bool {
	for _, ref := range *v.Referrers() {
		switch ref := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.Go:
			return false
		case ssa.CallInstruction:
		case *ssa.ChangeType:
			if !callsOnly(ref) {
				return false
			}
		case *ssa.BinOp: // compared with nil
		default:
			return false
		}
	}
	return true
}
