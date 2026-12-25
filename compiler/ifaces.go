package compiler

import (
	"go/token"
	"go/types"
	"sort"

	"github.com/cilium/ebpf/asm"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// Interfaces
//
// An interface value is two words, as in Go: which type is in it, and the
// value. The type is a number the compiler hands out, the tag, and 0 is the
// interface that is nil. The value is a pointer or an integer: there is no
// heap for anything larger to be put aside on, so a struct goes in by its
// address.
//
// The two words are a value like a small struct (kAgg): they live in the
// frame, are passed and returned as structs are, and cannot go into a map
// or a package-level variable, because the value can be a pointer.
//
// There is no call of a function that is only known at run time, so a call
// of a method through an interface is a chain of comparisons of the tag,
// with an ordinary call of the method of that type behind each. The types
// to compare with are the ones that are ever put into an interface anywhere
// in the package and that have the methods; the compiler has all of the
// program in front of it. x.(T) and a type switch are comparisons of the tag
// as well.
//
// An error is not such a value. It is one word, as it was before there were
// interfaces here: nil, or the number of the errors.New it came from. That
// keeps the common (result, error) cheap, and gives errors an identity: a
// package-level variable that is set to errors.New where it is declared is
// that number, so err == ErrNotFound and errors.Is work. What an error
// cannot be is a type of your own with an Error method.

var errorType = types.Universe.Lookup("error").Type()

func isError(t types.Type) bool { return types.Identical(t, errorType) }

// isIface reports whether t is an interface that is kept as two words:
// every interface but error.
func isIface(t types.Type) bool {
	_, ok := t.Underlying().(*types.Interface)
	if _, param := t.(*types.TypeParam); param {
		return false
	}
	return ok && !isError(t)
}

// typeName is the name of t as it is written in the package.
func (c *compiler) typeName(t types.Type) string {
	return types.TypeString(t, types.RelativeTo(c.spkg.Pkg))
}

// tagPanic is the tag of what recover gives: something, of no type that can
// be asked for.
const tagPanic = 1

// boxed gives the types that are put into an interface somewhere in the
// program's own code, in an order that is the same every time.
func (c *compiler) boxed() []types.Type {
	if c.boxedDone {
		return c.boxedTypes
	}
	c.boxedDone = true
	seen := map[string]types.Type{}
	for fn := range ssautil.AllFunctions(c.spkg.Prog) {
		if !c.ours(fn) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, ins := range b.Instrs {
				if mi, ok := ins.(*ssa.MakeInterface); ok && isIface(mi.Type()) {
					seen[types.TypeString(mi.X.Type(), nil)] = mi.X.Type()
				}
			}
		}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		c.boxedTypes = append(c.boxedTypes, seen[name])
	}
	return c.boxedTypes
}

// typeTag gives the tag of the type t in an interface, or -1 if nothing
// ever puts it into one.
func (c *compiler) typeTag(t types.Type) int64 {
	for i, b := range c.boxed() {
		if types.Identical(b, t) {
			return int64(i) + tagPanic + 1
		}
	}
	return -1
}

// implementers gives the types that can be in an interface of type t.
func (c *compiler) implementers(t types.Type) []types.Type {
	iface, ok := t.Underlying().(*types.Interface)
	if !ok {
		return nil
	}
	var out []types.Type
	for _, b := range c.boxed() {
		if types.Implements(b, iface) {
			out = append(out, b)
		}
	}
	return out
}

// ifaceWords loads the two words of the interface value v into R1, the tag,
// and R2.
func (g *fgen) ifaceWords(v ssa.Value) {
	if c, ok := v.(*ssa.Const); ok && c.Value == nil {
		g.emit(asm.Mov.Imm(asm.R1, 0))
		g.emit(asm.Mov.Imm(asm.R2, 0))
		return
	}
	base, off := g.mem(v)
	g.emit(asm.LoadMem(asm.R2, base, off+8, asm.DWord))
	g.emit(asm.LoadMem(asm.R1, base, off, asm.DWord))
}

// makeIface compiles the conversion of a value to an interface.
func (g *fgen) makeIface(v *ssa.MakeInterface) {
	onlyPanic := true
	for _, ref := range *v.Referrers() {
		if _, ok := ref.(*ssa.Panic); !ok {
			onlyPanic = false
		}
	}
	if onlyPanic {
		return // the argument of panic, which nothing can look at
	}
	t := v.X.Type()
	switch {
	case isError(v.Type()):
		g.errorf("an error is what errors.New gives in BPF: a type of your own cannot be one")
	case !isIface(v.Type()):
		g.errorf("%s", why(v.Type()))
	case g.kindOf(t) != kScalar || isError(t) || isFunc(t):
		g.errorf("a %s cannot be put in an interface in BPF, only a pointer or an integer: there is nowhere to keep a copy of it. Use its address", g.c.typeName(t))
	default:
		l := g.loc(v)
		g.emit(asm.StoreMem(asm.R10, l.off+8, g.use(v.X, asm.R1), asm.DWord))
		g.emit(storeImm(l.off, g.c.typeTag(t)))
	}
}

// changeIface compiles the conversion of an interface to another one that
// it is known to fit.
func (g *fgen) changeIface(v *ssa.ChangeInterface) {
	switch from, to := isIface(v.X.Type()), isIface(v.Type()); {
	case from && to:
		g.copyTo(g.loc(v), v.X)
	case to && isError(v.X.Type()):
		// An error in an interface: something, if it is not nil.
		l := g.loc(v)
		x := g.use(v.X, asm.R1)
		skip := g.e.newLabel(g.name)
		g.emit(asm.StoreMem(asm.R10, l.off+8, x, asm.DWord))
		g.emit(asm.StoreMem(asm.R10, l.off, x, asm.DWord))
		g.emit(asm.JEq.Imm(x, 0, skip))
		g.emit(storeImm(l.off, tagPanic))
		g.e.label(skip)
	default:
		g.errorf("an error is what errors.New gives in BPF: an interface value cannot be one")
	}
}

// typeAssert compiles x.(T), with or without the second result. A type
// switch is a series of these.
func (g *fgen) typeAssert(v *ssa.TypeAssert) {
	if !isIface(v.X.Type()) {
		g.errorf("an error has no type that can be asked for in BPF: compare it with the errors it can be")
		return
	}
	t := v.AssertedType
	dst := g.loc(v)
	if isIface(t) {
		// To another interface: any of the types that fit it.
		impls := g.c.implementers(t)
		if len(impls) == 0 && v.CommaOk {
			// Nothing fits: the answer is always no, and code for
			// yes would be code that is never reached.
			g.zero(loc{off: dst.off, size: 24})
			return
		}
		yes, done := g.e.newLabel(g.name), g.e.newLabel(g.name)
		g.ifaceWords(v.X)
		for _, impl := range impls {
			g.emit(asm.JEq.Imm(asm.R1, int32(g.c.typeTag(impl)), yes))
		}
		if !v.CommaOk {
			g.panicNow()
		} else {
			g.zero(loc{off: dst.off, size: 24})
			g.emit(asm.Ja.Label(done))
		}
		g.e.label(yes)
		g.emit(asm.StoreMem(asm.R10, dst.off, asm.R1, asm.DWord))
		g.emit(asm.StoreMem(asm.R10, dst.off+8, asm.R2, asm.DWord))
		if v.CommaOk {
			g.emit(storeImm(dst.off+16, 1))
		}
		g.e.label(done)
		return
	}
	if g.kindOf(t) != kScalar || isError(t) {
		g.errorf("a %s is never in an interface in BPF, only pointers and integers are", g.c.typeName(t))
		return
	}
	tag := g.c.typeTag(t)
	g.ifaceWords(v.X)
	if !v.CommaOk {
		g.emit(asm.JNE.Imm(asm.R1, int32(tag), g.panicLabel()))
		g.set(v, asm.R2)
		return
	}
	done := g.e.newLabel(g.name)
	g.zero(loc{off: dst.off, size: 16})
	g.emit(asm.JNE.Imm(asm.R1, int32(tag), done))
	g.emit(asm.StoreMem(asm.R10, dst.off, asm.R2, asm.DWord))
	g.emit(storeImm(dst.off+8, 1))
	g.e.label(done)
}

// panicNow jumps to the panic. It does so with a jump on a condition that is
// always true: what follows may be something no other jump leads to, an
// interface that no type is ever put into has no call to come back from, and
// the kernel refuses a program with instructions that cannot be reached by
// the look of its jumps.
func (g *fgen) panicNow() {
	g.emit(asm.Mov.Imm(asm.R0, 0))
	g.emit(asm.JEq.Imm(asm.R0, 0, g.panicLabel()))
}

// ifaceCompare compiles == and != on interface values.
func (g *fgen) ifaceCompare(v *ssa.BinOp) {
	isNil := func(x ssa.Value) bool {
		c, ok := x.(*ssa.Const)
		return ok && c.Value == nil
	}
	same, done := g.e.newLabel(g.name), g.e.newLabel(g.name)
	switch {
	case isNil(v.Y):
		g.ifaceWords(v.X)
		g.emit(asm.JEq.Imm(asm.R1, 0, same))
	case isNil(v.X):
		g.ifaceWords(v.Y)
		g.emit(asm.JEq.Imm(asm.R1, 0, same))
	default:
		// The same type and the same value.
		t := g.temp(16)
		g.ifaceWords(v.X)
		g.emit(asm.StoreMem(asm.R10, t.off, asm.R1, asm.DWord))
		g.emit(asm.StoreMem(asm.R10, t.off+8, asm.R2, asm.DWord))
		g.ifaceWords(v.Y)
		differ := g.e.newLabel(g.name)
		g.emit(asm.LoadMem(asm.R3, asm.R10, t.off, asm.DWord))
		g.emit(asm.JNE.Reg(asm.R1, asm.R3, differ))
		g.emit(asm.LoadMem(asm.R3, asm.R10, t.off+8, asm.DWord))
		g.emit(asm.JEq.Reg(asm.R2, asm.R3, same))
		g.e.label(differ)
	}
	eq := int32(0)
	if v.Op == token.EQL {
		eq = 1
	}
	g.emit(asm.Mov.Imm(asm.R3, 1-eq))
	g.emit(asm.Ja.Label(done))
	g.e.label(same)
	g.emit(asm.Mov.Imm(asm.R3, eq))
	g.e.label(done)
	g.set(v, asm.R3)
}

// invoke compiles the call of a method through an interface: a call of the
// method of the type that is in it, found by comparing the tag with every
// type it can be.
func (g *fgen) invoke(v *ssa.Call) {
	com := v.Common()
	if !isIface(com.Value.Type()) {
		g.errorf("%s of an error is not there in BPF: an error has no text, only an identity", com.Method.Name())
		return
	}
	res := com.Signature().Results()
	for i := range res.Len() {
		if isSlice(res.At(i).Type()) {
			g.errorf("%s: a method that is called through an interface cannot return a slice or a string in BPF", com.Method.Name())
			return
		}
	}
	tag, data := g.temp(8), g.temp(8)
	g.ifaceWords(com.Value)
	g.emit(asm.StoreMem(asm.R10, tag.off, asm.R1, asm.DWord))
	g.emit(asm.StoreMem(asm.R10, data.off, asm.R2, asm.DWord))
	done := g.e.newLabel(g.name)
	for _, t := range g.c.implementers(com.Value.Type()) {
		fn := g.c.spkg.Prog.LookupMethod(t, com.Method.Pkg(), com.Method.Name())
		if !g.c.ours(fn) {
			g.errorf("%s of %s is not available in BPF", com.Method.Name(), g.c.typeName(t))
			return
		}
		next := g.e.newLabel(g.name)
		g.emit(asm.LoadMem(asm.R0, asm.R10, tag.off, asm.DWord))
		g.emit(asm.JNE.Imm(asm.R0, int32(g.c.typeTag(t)), next))
		g.callFn(v, fn, &data)
		g.emit(asm.Ja.Label(done))
		g.e.label(next)
	}
	// Nil, which is a panic in Go too.
	g.panicNow()
	g.e.label(done)
}

// The numbers of errors. 1 is an error of no particular kind.

// errID gives the number of the error that the call of errors.New makes.
func (c *compiler) errID(call *ssa.Call) int64 {
	if c.errIDs == nil {
		c.errIDs = map[*ssa.Call]int64{}
	}
	id, ok := c.errIDs[call]
	if !ok {
		id = int64(len(c.errIDs)) + 2
		c.errIDs[call] = id
	}
	return id
}

// sentinel gives the number of the error in the package-level variable gl,
// if it is one that is set to errors.New where it is declared and nowhere
// else: var ErrNotFound = errors.New("not found").
func (c *compiler) sentinel(gl *ssa.Global) (int64, bool) {
	if id, ok := c.sentinels[gl]; ok || gl == nil {
		return id, id != 0
	}
	if c.sentinels == nil {
		c.sentinels = map[*ssa.Global]int64{}
	}
	c.sentinels[gl] = 0
	if gl == nil || gl.Pkg == nil {
		return 0, false
	}
	if init := gl.Pkg.Func("init"); gl.Pkg != c.spkg && (init == nil || len(init.Blocks) == 0) {
		// A package that is not compiled here, the standard library
		// for one: its error variables are taken for what they are by
		// convention, io.EOF and the like.
		if c.errNames == nil {
			c.errNames = map[string]int64{}
		}
		name := gl.Pkg.Pkg.Path() + "." + gl.Name()
		if _, ok := c.errNames[name]; !ok {
			c.errNames[name] = -int64(len(c.errNames)) - 1
		}
		c.sentinels[gl] = c.errNames[name]
		return c.sentinels[gl], true
	}
	var made *ssa.Call
	stores := 0
	scan := func(fn *ssa.Function) {
		for _, b := range fn.Blocks {
			for _, ins := range b.Instrs {
				st, ok := ins.(*ssa.Store)
				if !ok || st.Addr != ssa.Value(gl) {
					continue
				}
				stores++
				if call, ok := st.Val.(*ssa.Call); ok {
					if callee := call.Common().StaticCallee(); callee != nil && callee.RelString(nil) == "errors.New" {
						made = call
					}
				}
			}
		}
	}
	for _, m := range gl.Pkg.Members {
		if fn, ok := m.(*ssa.Function); ok {
			scan(fn)
			for _, anon := range fn.AnonFuncs {
				scan(anon)
			}
		}
	}
	if made == nil || stores != 1 || made.Parent() != gl.Pkg.Func("init") {
		return 0, false
	}
	c.sentinels[gl] = c.errID(made)
	return c.sentinels[gl], true
}

// errorsIs compiles errors.Is(err, target). Nothing wraps an error here, so
// it is the same error or it is not.
func errorsIs(g *fgen, v *ssa.Call, args []ssa.Value) {
	x := g.use(args[0], asm.R1)
	if x != asm.R1 {
		g.emit(asm.Mov.Reg(asm.R1, x))
	}
	y := g.use(args[1], asm.R2)
	same := g.e.newLabel(g.name)
	g.emit(asm.Mov.Imm(asm.R3, 1))
	g.emit(asm.JEq.Reg(asm.R1, y, same))
	g.emit(asm.Mov.Imm(asm.R3, 0))
	g.e.label(same)
	g.set(v, asm.R3)
}

func init() {
	intrinsics["errors.Is"] = errorsIs
}
