package compiler

import (
	"go/token"
	"go/types"
	"strconv"
	"strings"

	"github.com/cilium/ebpf/asm"
	"golang.org/x/tools/go/ssa"
)

// Functions as arguments
//
// BPF has no call of a function that is only known at run time. But where a
// function is passed to another one, apply(xs, double), it is known when
// compiling: so apply is compiled once for every function it is given, the
// way it is compiled once for every kind of slice (slices.go), and in that
// copy a call of the parameter is a call of double.
//
// Which functions a copy is for is part of the name of its variant: behind
// the letters for the slices there is an F and a number for every place of
// the function that holds a function, "mF3_7". Those places are its
// parameters that are functions, and after them the variables of the
// functions around it that are, if it is a literal: a parameter f that a
// literal in apply uses is such a variable. The numbers are from a table of
// the compiler (fnTable), and n is for nil.
//
// A function literal that uses variables of the function around it brings
// those along (closures.go): where it is passed, pointers to the variables
// are passed too, as further arguments behind the ordinary ones. The copy of
// apply takes them as further parameters and hands them on when it calls the
// literal, or passes it to yet another function. Inside the copy they are
// known by the literal's own free variables, which are values that nothing
// else in that function uses. A variable that holds a function is not passed
// that way: which function it is, is part of the entry in the table.
//
// What this needs is that the function is known where it is passed: a
// function by its name, a method of a value, a literal, nil, or a parameter
// or variable that is one of these and is set once. A function that is
// stored in a struct or a map, returned, or chosen at run time is still not
// there.

func isFunc(t types.Type) bool {
	_, ok := t.Underlying().(*types.Signature)
	return ok
}

// funcCell reports whether v is the address of a variable that holds a
// function: one that a literal uses.
func funcCell(v ssa.Value) bool {
	switch v.(type) {
	case *ssa.Alloc, *ssa.FreeVar:
		p, ok := v.Type().Underlying().(*types.Pointer)
		return ok && isFunc(p.Elem())
	}
	return false
}

// boundFn is an entry of the table: a function, and for a literal which
// functions its variables that hold functions stand for.
type boundFn struct {
	fn    *ssa.Function
	cells []int // entries of the table, -1 for nil
}

// fnVal is a function value that is known when compiling: its entry in the
// table, -1 for the nil function, and for a literal the addresses of its
// other variables.
type fnVal struct {
	id    int
	binds []ssa.Value
}

var nilFn = fnVal{id: -1}

// splitPK takes the name of a variant apart: the letters for the slices,
// and the functions.
func splitPK(pk string) (letters, fns string) {
	if i := strings.IndexByte(pk, 'F'); i >= 0 {
		return pk[:i], pk[i+1:]
	}
	return pk, ""
}

func (c *compiler) fnID(fn *ssa.Function, cells []int) int {
	key := fn.String()
	for _, id := range cells {
		key += "," + strconv.Itoa(id)
	}
	// Two functions can have one name, a literal in a generic function
	// for one: so the name only narrows it down.
	for _, id := range c.fnIDs[key] {
		if c.fnTable[id].fn == fn {
			return id
		}
	}
	if c.fnIDs == nil {
		c.fnIDs = map[string][]int{}
	}
	c.fnTable = append(c.fnTable, boundFn{fn, cells})
	c.fnIDs[key] = append(c.fnIDs[key], len(c.fnTable)-1)
	return len(c.fnTable) - 1
}

// entry gives the function of an entry of the table, nil for nil.
func (c *compiler) entry(id int) *ssa.Function {
	if id < 0 || id >= len(c.fnTable) {
		return nil
	}
	return c.fnTable[id].fn
}

func fnPart(ids []int) string {
	if len(ids) == 0 {
		return ""
	}
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = "n"
		if id >= 0 {
			parts[i] = strconv.Itoa(id)
		}
	}
	return "F" + strings.Join(parts, "_")
}

// slots gives the places of f that hold a function: its parameters that
// are functions, and the variables of the functions around it that are.
func slots(f *ssa.Function) []ssa.Value {
	var out []ssa.Value
	for _, p := range f.Params {
		if isFunc(p.Type()) {
			out = append(out, p)
		}
	}
	for _, v := range f.FreeVars {
		if funcCell(v) {
			out = append(out, v)
		}
	}
	return out
}

// slot gives the entry that the place v of f stands for in the variant pk.
func (c *compiler) slot(f *ssa.Function, pk string, v ssa.Value) (int, bool) {
	_, fns := splitPK(pk)
	if fns == "" {
		return 0, false
	}
	ids := strings.Split(fns, "_")
	for i, s := range slots(f) {
		if s != v || i >= len(ids) {
			continue
		}
		if ids[i] == "n" {
			return -1, true
		}
		n, err := strconv.Atoi(ids[i])
		return n, err == nil && n < len(c.fnTable)
	}
	return 0, false
}

// carried gives the variables that come with entry id: those of a literal
// that do not hold a function, and those that come with the ones that do.
func (c *compiler) carried(id int) []ssa.Value {
	if id < 0 || id >= len(c.fnTable) {
		return nil
	}
	e := c.fnTable[id]
	var out []ssa.Value
	n := 0
	for _, v := range e.fn.FreeVars {
		if !funcCell(v) {
			out = append(out, v)
			continue
		}
		if n < len(e.cells) {
			out = append(out, c.carried(e.cells[n])...)
		}
		n++
	}
	return out
}

// hidden gives the further parameters of the variant pk of f, in the order
// they are passed: what comes with the functions that f's own variables
// stand for is among its variables, see ownVars; this is what comes with
// its parameters.
func (c *compiler) hidden(f *ssa.Function, pk string) []ssa.Value {
	var out []ssa.Value
	for _, s := range slots(f) {
		if _, ok := s.(*ssa.Parameter); !ok {
			continue
		}
		if id, ok := c.slot(f, pk, s); ok {
			out = append(out, c.carried(id)...)
		}
	}
	return out
}

// ownVars gives the variables of the functions around f that it is passed
// when it is called: a pointer to each, and for one that holds a function
// what comes with that function.
func (c *compiler) ownVars(f *ssa.Function, pk string) []ssa.Value {
	var out []ssa.Value
	for _, v := range f.FreeVars {
		if !funcCell(v) {
			out = append(out, v)
		} else if id, ok := c.slot(f, pk, v); ok {
			out = append(out, c.carried(id)...)
		}
	}
	return out
}

// setOnce gives the function that is stored in the variable a, if that
// happens in one place.
func setOnce(a *ssa.Alloc) (ssa.Value, bool) {
	var val ssa.Value
	for _, ref := range *a.Referrers() {
		switch ref := ref.(type) {
		case *ssa.Store:
			if ref.Addr != ssa.Value(a) || val != nil {
				return nil, false
			}
			val = ref.Val
		case *ssa.UnOp, *ssa.MakeClosure, *ssa.DebugRef:
		default:
			return nil, false
		}
	}
	return val, val != nil
}

// fnValue works out which function v is, in the variant pk of f.
func (c *compiler) fnValue(f *ssa.Function, pk string, v ssa.Value) (fnVal, bool) {
	return c.fnValueN(f, pk, v, 0)
}

func (c *compiler) fnValueN(f *ssa.Function, pk string, v ssa.Value, depth int) (fnVal, bool) {
	if depth > 16 {
		return fnVal{}, false
	}
	switch v := v.(type) {
	case *ssa.Function:
		return fnVal{id: c.fnID(v, nil)}, len(v.FreeVars) == 0
	case *ssa.MakeClosure:
		fn, ok := v.Fn.(*ssa.Function)
		if !ok || len(v.Bindings) != len(fn.FreeVars) {
			return fnVal{}, false
		}
		var cells []int
		var binds []ssa.Value
		for i, b := range v.Bindings {
			if !funcCell(fn.FreeVars[i]) {
				binds = append(binds, b)
				continue
			}
			cell, ok := c.cellValue(f, pk, b, depth+1)
			if !ok {
				return fnVal{}, false
			}
			cells = append(cells, cell.id)
			binds = append(binds, cell.binds...)
		}
		return fnVal{c.fnID(fn, cells), binds}, true
	case *ssa.ChangeType:
		return c.fnValueN(f, pk, v.X, depth+1)
	case *ssa.Const:
		return nilFn, v.Value == nil && isFunc(v.Type())
	case *ssa.Parameter:
		if id, ok := c.slot(f, pk, v); ok {
			return fnVal{id, c.carried(id)}, true
		}
	case *ssa.UnOp:
		if v.Op == token.MUL && funcCell(v.X) {
			return c.cellValue(f, pk, v.X, depth+1)
		}
	}
	return fnVal{}, false
}

// cellValue works out which function the variable at addr holds.
func (c *compiler) cellValue(f *ssa.Function, pk string, addr ssa.Value, depth int) (fnVal, bool) {
	switch a := addr.(type) {
	case *ssa.Alloc:
		if val, ok := setOnce(a); ok {
			return c.fnValueN(f, pk, val, depth)
		}
	case *ssa.FreeVar:
		if id, ok := c.slot(f, pk, a); ok {
			return fnVal{id, c.carried(id)}, true
		}
	}
	return fnVal{}, false
}

// calleeOf works out which function a call goes to: one that is named, a
// literal, or a parameter that stands for one. known is false if that cannot
// be told; the function is nil for a call of nil.
func (c *compiler) calleeOf(f *ssa.Function, pk string, com *ssa.CallCommon) (fn *ssa.Function, known bool) {
	if com.IsInvoke() {
		return nil, false
	}
	if _, ok := com.Value.(*ssa.Builtin); ok {
		return nil, false
	}
	if s := c.static(com); s != nil {
		return s, true
	}
	fv, ok := c.fnValue(f, pk, com.Value)
	return c.shim(c.entry(fv.id)), ok
}

// callArgs gives what a call passes: its arguments but for the functions
// among them, then the variables of the literal that is called, then those
// of the literals that are passed. fns names the functions that the places
// of the callee stand for, for its variant. ok is false if one of them is
// not known.
func (c *compiler) callArgs(f *ssa.Function, pk string, com *ssa.CallCommon) (args []ssa.Value, fns string, ok bool) {
	var ids, cells []int
	var binds, late []ssa.Value
	ok = true
	if _, isFn := com.Value.(*ssa.Function); !isFn && !com.IsInvoke() {
		if cal, known := c.fnValue(f, pk, com.Value); known && cal.id >= 0 {
			binds, cells = cal.binds, c.fnTable[cal.id].cells
		}
	}
	for _, a := range com.Args {
		if !isFunc(a.Type()) {
			args = append(args, a)
			continue
		}
		fv, known := c.fnValue(f, pk, a)
		if !known {
			ok = false
			continue
		}
		ids = append(ids, fv.id)
		late = append(late, fv.binds...)
	}
	args = append(append(args, binds...), late...)
	return args, fnPart(append(ids, cells...)), ok
}

const notKnown = "a function that is passed to another must be known where it is passed in BPF: a function, a function literal, nil, or a parameter or variable that is one of these and is set once"

// callArgs is the compiler's callArgs for a call in this function. It
// reports a function that is not known, and gives nothing then.
func (g *fgen) callArgs(com *ssa.CallCommon) ([]ssa.Value, bool) {
	args, _, ok := g.c.callArgs(g.f, g.pk, com)
	if !ok {
		g.errorf("%s", notKnown)
	}
	return args, ok
}

// funcCompare compiles f == nil and f != nil, which are known when
// compiling.
func (g *fgen) funcCompare(v *ssa.BinOp) {
	x, okx := g.c.fnValue(g.f, g.pk, v.X)
	y, oky := g.c.fnValue(g.f, g.pk, v.Y)
	if !okx || !oky || (x.id >= 0 && y.id >= 0) {
		g.errorf("a function can only be compared with nil, and must be known when compiling to be in BPF")
		return
	}
	same := x.id < 0 && y.id < 0
	d := g.out(v, asm.R1)
	if same == (v.Op == token.EQL) {
		g.movImm(d, 1)
	} else {
		g.movImm(d, 0)
	}
	g.set(v, d)
}

// funcVar checks a variable that holds a function, which a literal uses:
// what it holds must be known.
func (g *fgen) funcVar(a *ssa.Alloc) {
	if _, ok := g.c.cellValue(g.f, g.pk, a, 0); !ok {
		g.errorf("%s", notKnown)
	}
}
