package compiler

import (
	"cmp"
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"math"
	"reflect"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/miekg/bpf/rt"
	"golang.org/x/tools/go/ssa"
)

// Code generation model
//
// Where values live:
//
//   scalars (ints, bools, pointers)  a callee-saved register R6-R9 when the
//                                    register allocator (regalloc.go) finds
//                                    one free for the value's whole life,
//                                    otherwise an 8 byte stack slot
//   packet slices                    two stack slots: pointer, data_end
//   structs and arrays               the stack, in Go's memory layout
//   tuples                           the stack, component after component
//
// Addresses (&x, &x.f, &a[i]) are never stored: they are recomputed where
// they are used, so accesses become "load [base+off]", which is the form the
// verifier wants for context, packet and map value pointers.
//
// Register use:
//
//   R6-R9      homes of SSA values; they survive helper and function calls
//   R1-R3      operands, and call arguments
//   R0, R4, R5 address computation (ea); R0 is also the call result, R5 the
//              temporary of memory copies

const maxStack = 512

// emitter collects instructions and resolves labels.
type emitter struct {
	insns   asm.Instructions
	pending []string
	alias   map[string]string
	next    int
	relos   []rt.Relo

	// Source information: the position each instruction was compiled
	// from, and where each function starts.
	cur   token.Pos
	pos   []token.Pos
	funcs []rt.Func
}

func (e *emitter) label(name string) { e.pending = append(e.pending, name) }

func (e *emitter) newLabel(prefix string) string {
	e.next++
	return fmt.Sprintf("%s.L%d", prefix, e.next)
}

func (e *emitter) emit(ins asm.Instruction) {
	if len(e.pending) > 0 {
		ins = ins.WithSymbol(e.pending[0])
		for _, a := range e.pending[1:] {
			e.alias[a] = e.pending[0]
		}
		e.pending = nil
	}
	e.insns = append(e.insns, ins)
	e.pos = append(e.pos, e.cur)
}

// toEnd moves the instructions from a up to b to the end. A function of a
// BPF program is one run of instructions, so the body of a map loop, which
// is a function of its own and is compiled in the middle of the function it
// is part of, cannot stay there.
func (e *emitter) toEnd(a, b int) {
	n := len(e.insns)
	e.insns = append(append(append(asm.Instructions(nil), e.insns[:a]...), e.insns[b:]...), e.insns[a:b]...)
	e.pos = append(append(append([]token.Pos(nil), e.pos[:a]...), e.pos[b:]...), e.pos[a:b]...)
	move := func(i int) int {
		switch {
		case i >= a && i < b:
			return i + n - b
		case i >= b:
			return i - (b - a)
		}
		return i
	}
	for i := range e.relos {
		e.relos[i].Insn = move(e.relos[i].Insn)
	}
	for i := range e.funcs {
		e.funcs[i].Insn = move(e.funcs[i].Insn)
	}
	sort.SliceStable(e.funcs, func(i, j int) bool { return e.funcs[i].Insn < e.funcs[j].Insn })
}

func (e *emitter) finish() asm.Instructions {
	for i, ins := range e.insns {
		if canon, ok := e.alias[ins.Reference()]; ok {
			e.insns[i] = ins.WithReference(canon)
		}
	}
	return e.insns
}

type loc struct {
	off  int16 // relative to the frame pointer, negative
	size int   // bytes reserved
}

type kind int

const (
	kNone   kind = iota // no storage (empty tuple, zero-size)
	kScalar             // integer, bool or pointer
	kSlice              // slice: of the packet or of an array, see slices.go
	kAgg                // struct or array
	kTuple
	kHandle // map or channel
	kBad
)

type fgen struct {
	pk string // the variant of the function that is compiled: see slices.go, funcvals.go

	strRanges map[*ssa.Range]*strRange // the ranges over strings: see strrange.go
	c         *compiler
	e         *emitter
	f         *ssa.Function
	name      string
	entry     bool
	frame     int
	locs      map[ssa.Value]loc
	regions   map[*ssa.Alloc]loc
	phiTmp    map[*ssa.Phi]loc
	homes     map[ssa.Value]asm.Register // values kept in R6-R9
	elide     map[ssa.Value]bool         // struct loads folded into their only use

	// A call to bpf.Printf builds a []any of its arguments. That slice is
	// never materialised: skip marks the instructions that build it, fwd
	// says which call reads a value that was boxed for it, and printfArgs
	// lists the values of each call.
	skip       map[ssa.Instruction]bool
	fwd        map[ssa.Instruction]ssa.Instruction
	printfArgs map[*ssa.Call][]ssa.Value
	orArgs     map[*ssa.Call][]ssa.Value // the values of a cmp.Or call
	clears     []string                  // functions that take the entries out of a map, for clear
	fused      map[ssa.Value]bool        // comparisons folded into the branch
	callees    []target
	si         *sliceInfo // the kind of every slice in the function

	tails   map[*ssa.Call]*tail      // tail calls, see tailcall.go
	tailIfs map[*ssa.If]*tailIf      // branches on whether a program slot is nil
	dead    map[*ssa.BasicBlock]bool // blocks a tail call takes the place of

	defers []*deferSite // the defer statements, in the order they can run
	retVal loc          // with defers: which return to go back to after them, see runDefers
	backs  []string     // the labels of those returns
	panics bool
	failTo string // where a failed bounds check goes instead of panicking

	// sync.Mutex: which Lock an instruction runs under, the Lock of the
	// instruction being compiled, and all of them. See mutex.go.
	// recover: where a function that calls it keeps the pointer it is
	// given to the panic state of its caller, and that state in a function
	// with a deferred call that recovers. See recover.go.
	recArg    loc
	state     loc
	recovered bool

	held   map[ssa.Instruction]*lockSite
	lock   *lockSite
	locks  []*lockSite
	loops  []*rangeLoop
	each   []*mapLoop // loops over maps, see each.go
	cb     *mapLoop   // the one whose body is being compiled
	shadow [3]loc     // where R6-R8 are kept across a call of such a body
	pos    token.Pos  // position of the instruction being compiled
	tooBig bool

	// Frame space is reused once a value is dead. freeAfter lists the
	// values whose last use is a given instruction.
	freeAfter map[ssa.Instruction][]ssa.Value
	free      []loc // frame space that is not in use, see alloc
	temps     []loc

	typedMemo map[ssa.Value]bool // see typed

	// A function that leaves its results in the caller's frame (see
	// resultPtr) gets a hidden first argument pointing there. retPtr is
	// where that pointer is kept.
	viaPtr bool
	retPtr loc

	next       *ssa.BasicBlock     // the block laid out after the current one
	pktChecked map[ssa.Value]int64 // packet bytes already bounds-checked in this block
	pktLen     map[*ssa.BasicBlock][]pktLen
}

// target is a function to compile, for one combination of the kinds of its
// slice parameters.
type target struct {
	fn *ssa.Function
	pk string
}

func newFgen(c *compiler, e *emitter, f *ssa.Function, pk string, entry bool) *fgen {
	return &fgen{
		c: c, e: e, f: f, pk: pk, name: variantName(f, pk), entry: entry,
		si:      c.slices(f, pk),
		locs:    map[ssa.Value]loc{},
		regions: map[*ssa.Alloc]loc{},
		phiTmp:  map[*ssa.Phi]loc{},
		homes:   map[ssa.Value]asm.Register{},
		elide:   map[ssa.Value]bool{},

		skip:       map[ssa.Instruction]bool{},
		fwd:        map[ssa.Instruction]ssa.Instruction{},
		printfArgs: map[*ssa.Call][]ssa.Value{},
		orArgs:     map[*ssa.Call][]ssa.Value{},
		fused:      map[ssa.Value]bool{},

		typedMemo: map[ssa.Value]bool{},
		freeAfter: map[ssa.Instruction][]ssa.Value{},
	}
}

func (g *fgen) emit(ins asm.Instruction) {
	if g.lock != nil && ins.OpCode.JumpOp() == asm.Call && !g.lock.told {
		g.lock.told = true
		g.errorf("this calls the kernel or a function while a sync.Mutex is held, which the kernel does not allow: between Lock and Unlock there can only be code that stays in the program (no maps, no helpers, no loops over a range)")
	}
	if g.cb != nil {
		// The body of a map loop has its frame in R9: see each.go.
		if ins.Dst == asm.R10 {
			ins.Dst = asm.R9
		}
		if ins.Src == asm.R10 {
			ins.Src = asm.R9
		}
	}
	g.e.cur = g.pos
	g.e.emit(ins)
}

func (g *fgen) errorf(format string, args ...any) {
	pos := g.pos
	if !pos.IsValid() {
		pos = g.f.Pos()
	}
	g.c.errorf(pos, format, args...)
}

func (g *fgen) blockLabel(b *ssa.BasicBlock) string {
	if out, ok := g.bodyLabel(b); ok {
		return out
	}
	return fmt.Sprintf("%s.b%d", g.name, b.Index)
}

func (g *fgen) panicLabel() string {
	if g.failTo != "" {
		return g.failTo
	}
	if l := g.lock; l != nil && !l.deferred {
		// A panic with the lock held gives it back first.
		l.stub, g.panics = true, true
		return l.label
	}
	if g.cb != nil {
		g.cb.usesBad = true
		return g.cb.name + ".bad"
	}
	g.panics = true
	return g.name + ".panic"
}

// ---- types ----------------------------------------------------------------

func (g *fgen) kindOf(t types.Type) kind {
	switch u := t.Underlying().(type) {
	case *types.Basic:
		if u.Info()&(types.IsInteger|types.IsBoolean) != 0 || u.Kind() == types.UnsafePointer {
			return kScalar
		}
		if u.Info()&types.IsString != 0 {
			return kSlice
		}
		if u.Kind() == types.UntypedNil {
			return kScalar
		}
		return kBad
	case *types.Pointer:
		return kScalar
	case *types.Slice:
		if g.c.plain(u.Elem()) && g.c.sizes.Sizeof(u.Elem()) > 0 {
			return kSlice
		}
		return kBad
	case *types.Struct, *types.Array:
		if g.c.sizes.Sizeof(t) == 0 {
			return kNone
		}
		return kAgg
	case *types.Tuple:
		if u.Len() == 0 {
			return kNone
		}
		return kTuple
	case *types.Map, *types.Chan:
		return kHandle
	case *types.Interface:
		// An error is a word, any other interface is two: see ifaces.go.
		if isError(t) {
			return kScalar
		}
		return kAgg
	}
	return kBad
}

// why explains what about type t does not work in BPF.
func why(t types.Type) string {
	switch u := t.Underlying().(type) {
	case *types.Basic:
		switch {
		case u.Info()&types.IsFloat != 0, u.Info()&types.IsComplex != 0:
			return "floating point is not supported in BPF"
		case u.Info()&types.IsString != 0:
			return "a string cannot be stored in BPF; use a fixed-size byte array"
		}
	case *types.Interface:
		return "an interface value can be a local variable, a parameter or a result in BPF: it cannot be kept in a map or a package-level variable"
	case *types.Slice:
		return "a slice must be of integers, or arrays or structs of them, and cut from the packet or an array in BPF"
	case *types.Signature:
		return "a function can only be called or passed to a function in BPF: it cannot be stored, returned or chosen at run time"
	case *types.Map, *types.Chan:
		return "maps and channels must be package-level variables in BPF"
	}
	return fmt.Sprintf("values of type %s are not supported here in BPF", t)
}

// slotSize is the number of frame bytes a value of type t occupies.
func (g *fgen) slotSize(t types.Type) int {
	switch g.kindOf(t) {
	case kScalar, kHandle:
		return 8
	case kSlice:
		return 8 * sliceWords
	case kAgg:
		return int(g.c.sizes.Sizeof(t)+7) &^ 7
	case kTuple:
		tup := t.Underlying().(*types.Tuple)
		n := 0
		for v := range tup.Variables() {
			n += g.slotSize(v.Type())
		}
		return n
	}
	return 0
}

func (g *fgen) memSize(t types.Type) int64 { return g.c.sizes.Sizeof(t) }
func (g *fgen) alignOf(t types.Type) int64 { return g.c.sizes.Alignof(t) }

func asmSize(n int64) asm.Size {
	switch n {
	case 1:
		return asm.Byte
	case 2:
		return asm.Half
	case 4:
		return asm.Word
	}
	return asm.DWord
}

// intInfo returns the width in bytes and signedness of a scalar type.
func (g *fgen) intInfo(t types.Type) (size int64, signed bool) {
	if b, ok := t.Underlying().(*types.Basic); ok {
		if b.Info()&types.IsBoolean != 0 {
			return 1, false
		}
		if b.Info()&types.IsInteger != 0 {
			return g.c.sizes.Sizeof(t), b.Info()&types.IsUnsigned == 0
		}
	}
	return 8, false
}

// norm widens the low bytes of r to 64 bits according to t.
func (g *fgen) norm(r asm.Register, t types.Type) {
	size, signed := g.intInfo(t)
	switch {
	case size >= 8:
	case signed:
		sh := int32(64 - 8*size)
		g.emit(asm.LSh.Imm(r, sh))
		g.emit(asm.ArSh.Imm(r, sh))
	case size == 4:
		g.emit(asm.Mov.Reg32(r, r))
	case size == 2:
		g.emit(asm.And.Imm(r, 0xffff))
	case size == 1:
		if b, ok := t.Underlying().(*types.Basic); ok && b.Info()&types.IsBoolean != 0 {
			return
		}
		g.emit(asm.And.Imm(r, 0xff))
	}
}

// ---- frame ----------------------------------------------------------------

func (g *fgen) alloc(n int) loc {
	n = (n + 7) &^ 7
	// The smallest free piece that is large enough; what is left of it
	// stays free.
	best := -1
	for i, f := range g.free {
		if f.size >= n && (best < 0 || f.size < g.free[best].size) {
			best = i
		}
	}
	if best >= 0 {
		f := g.free[best]
		if f.size == n {
			g.free = append(g.free[:best], g.free[best+1:]...)
		} else {
			g.free[best] = loc{off: f.off + int16(n), size: f.size - n}
		}
		return loc{off: f.off, size: n}
	}
	g.frame += n
	if g.frame > maxStack && !g.tooBig {
		g.tooBig = true
		g.c.errorf(g.f.Pos(), "%s needs more than the %d bytes of stack BPF allows; use fewer or smaller local variables, or move large structs into a map", g.name, maxStack)
	}
	return loc{off: int16(-g.frame), size: n}
}

// temp reserves frame space until the end of the current instruction.
// giveBack returns frame space to alloc, joined with free space next to it.
func (g *fgen) giveBack(l loc) {
	for joined := true; joined; {
		joined = false
		for i, f := range g.free {
			switch {
			case f.off+int16(f.size) == l.off:
				l = loc{off: f.off, size: f.size + l.size}
			case l.off+int16(l.size) == f.off:
				l.size += f.size
			default:
				continue
			}
			g.free = append(g.free[:i], g.free[i+1:]...)
			joined = true
			break
		}
	}
	g.free = append(g.free, l)
}

func (g *fgen) temp(n int) loc {
	l := g.alloc(n)
	g.temps = append(g.temps, l)
	return l
}

// loc returns where v is stored in the frame, reserving space on first use.
func (g *fgen) loc(v ssa.Value) loc {
	if l, ok := g.locs[v]; ok {
		return l
	}
	var l loc
	if x, ok := g.sameSlice(v); ok {
		return g.loc(x)
	}
	if ex, ok := v.(*ssa.Extract); ok {
		// A tuple component is addressed inside its tuple.
		base := g.loc(ex.Tuple)
		tup := ex.Tuple.Type().Underlying().(*types.Tuple)
		off := 0
		for i := 0; i < ex.Index; i++ {
			off += g.slotSize(tup.At(i).Type())
		}
		l = loc{off: base.off + int16(off), size: g.slotSize(v.Type())}
	} else {
		l = g.alloc(g.slotSize(v.Type()))
	}
	g.locs[v] = l
	return l
}

// sameSlice reports whether v is a slice under another type, bpf.Packet as
// []byte, and gives the slice it is. Such a value is not a copy: it is the
// other one, where that one is. Only what a phi reads is a copy, as the
// moves of phis are of values that each have a place of their own.
func (g *fgen) sameSlice(v ssa.Value) (ssa.Value, bool) {
	ct, ok := v.(*ssa.ChangeType)
	if !ok || g.kindOf(ct.Type()) != kSlice || g.kindOf(ct.X.Type()) != kSlice {
		return nil, false
	}
	if _, isConst := ct.X.(*ssa.Const); isConst {
		return nil, false
	}
	for _, r := range *ct.Referrers() {
		if _, isPhi := r.(*ssa.Phi); isPhi {
			return nil, false
		}
	}
	return ct.X, true
}

func (g *fgen) region(a *ssa.Alloc) loc {
	if l, ok := g.regions[a]; ok {
		return l
	}
	elem := a.Type().Underlying().(*types.Pointer).Elem()
	size := g.slotSize(elem)
	if g.kindOf(elem) == kBad || g.kindOf(elem) == kHandle {
		g.c.errorf(a.Pos(), "%s", why(elem))
		size = 8
	}
	l := g.alloc(max(size, 8))
	g.regions[a] = l
	return l
}

// ---- constants ------------------------------------------------------------

func (g *fgen) constVal(c *ssa.Const) int64 {
	if c.Value == nil {
		return 0 // nil or zero value
	}
	switch c.Value.Kind() {
	case constant.Bool:
		if constant.BoolVal(c.Value) {
			return 1
		}
		return 0
	case constant.Int:
		if _, signed := g.intInfo(c.Type()); signed {
			return c.Int64()
		}
		return int64(c.Uint64())
	}
	g.errorf("%s", why(c.Type()))
	return 0
}

func fits32(v int64) bool { return v >= math.MinInt32 && v <= math.MaxInt32 }

func (g *fgen) movImm(r asm.Register, v int64) {
	if fits32(v) {
		g.emit(asm.Mov.Imm(r, int32(v)))
	} else {
		g.emit(asm.LoadImm(r, v, asm.DWord))
	}
}

// imm returns v as a 32 bit immediate when the instruction's sign extension
// of that immediate gives back the same 64 bit value.
func (g *fgen) imm(v ssa.Value) (int32, bool) {
	c, ok := v.(*ssa.Const)
	if !ok || !word(g.kindOf(c.Type())) {
		return 0, false
	}
	n := g.constVal(c)
	if !fits32(n) {
		return 0, false
	}
	return int32(n), true
}

// ---- addresses ------------------------------------------------------------

type addrKind int

const (
	aPtr    addrKind = iota // a pointer value (base)
	aFrame                  // the stack frame
	aPkt                    // a packet slice (base)
	aGlobal                 // the package's global data
	aMem                    // an element of a memory slice (base)
)

// index is a run-time array index on the way to an address.
type index struct {
	v     ssa.Value
	scale int64 // element size
	n     int64 // array length, -1 if unknown
}

type addr struct {
	kind addrKind
	base ssa.Value
	off  int64
	idx  []index // run-time indexes, outermost first

	// Memory reached through a //bpf:kernel struct: the offsets of these
	// fields are only known when the program is loaded.
	kernel bool
	relo   []rt.FieldRef

	// For aMem: which element of the slice, a value or a constant, and
	// the size of an element.
	elem  ssa.Value
	elemN int64
	es    int64

	// For aFrame: a local variable with an array in it, and no pointers.
	// What is stored there is followed by plainBytes.
	plain bool
}

func (g *fgen) addrOf(p ssa.Value) addr {
	switch p := p.(type) {
	case *ssa.Alloc:
		elem := p.Type().Underlying().(*types.Pointer).Elem()
		return addr{kind: aFrame, off: int64(g.region(p).off), plain: hasArray(elem) && !hasPointer(elem)}
	case *ssa.Convert:
		if x, ok := ptrCast(p); ok {
			return g.addrOf(x)
		}
	case *ssa.Global:
		gv := g.c.global(g, p)
		if gv == nil {
			return addr{kind: aFrame, off: -8}
		}
		return addr{kind: aGlobal, off: gv.Offset}
	case *ssa.FieldAddr:
		a := g.addrOf(p.X)
		elem := p.X.Type().Underlying().(*types.Pointer).Elem()
		st := elem.Underlying().(*types.Struct)
		if kname, ok := g.c.kernelStruct(elem); ok {
			f := st.Field(p.Field)
			ref := rt.FieldRef{Struct: kname, Member: memberName(st, p.Field)}
			if _, nested := g.c.kernelStruct(f.Type()); !nested {
				if !g.c.plain(f.Type()) && !isPointer(f.Type()) {
					g.errorf("field %s of kernel struct %s must be an integer, an array, a pointer or another //bpf:kernel struct", f.Name(), kname)
				}
				ref.Size = uint32(g.memSize(f.Type()))
			}
			a.kernel = true
			a.relo = append(append([]rt.FieldRef(nil), a.relo...), ref)
			return a
		}
		if a.kernel {
			g.errorf("a struct nested in a //bpf:kernel struct must itself be marked //bpf:kernel")
		}
		a.off += g.fieldOffset(st, p.Field)
		return a
	case *ssa.SliceToArrayPointer:
		// [4]byte(p[4:8]): the start of the slice, seen as an array.
		// That the slice is long enough is checked where the
		// conversion is, see instr.
		t, ok := p.X.Type().Underlying().(*types.Slice)
		if !ok || g.kindOf(t) != kSlice {
			g.errorf("%s", why(p.X.Type()))
			return addr{base: p.X}
		}
		if !g.sk(p.X).packet() {
			return addr{kind: aMem, base: p.X, es: g.memSize(t.Elem())}
		}
		return addr{kind: aPkt, base: p.X}
	case *ssa.IndexAddr:
		var a addr
		var elem types.Type
		n := int64(-1)
		switch t := p.X.Type().Underlying().(type) {
		case *types.Pointer:
			arr := t.Elem().Underlying().(*types.Array)
			a, elem, n = g.addrOf(p.X), arr.Elem(), arr.Len()
		case *types.Slice:
			if g.kindOf(t) != kSlice {
				g.errorf("%s", why(t))
			}
			if !g.sk(p.X).packet() {
				a = addr{kind: aMem, base: p.X, es: g.memSize(t.Elem())}
				if c, ok := p.Index.(*ssa.Const); ok {
					a.elemN = g.constVal(c)
				} else {
					a.elem = p.Index
				}
				return a
			}
			a, elem = addr{kind: aPkt, base: p.X}, t.Elem()
		default:
			g.errorf("%s", why(p.X.Type()))
			return addr{base: p.X}
		}
		es := g.memSize(elem)
		if c, ok := p.Index.(*ssa.Const); ok {
			i := g.constVal(c)
			if n >= 0 && (i < 0 || i >= n) {
				g.errorf("index %d out of range [0:%d]", i, n)
			}
			a.off += i * es
			return a
		}
		a.idx = append(append([]index(nil), a.idx...), index{p.Index, es, n})
		return a
	}
	return addr{kind: aPtr, base: p}
}

// throughKernel reports whether the address p goes through a //bpf:kernel
// struct.
func (g *fgen) throughKernel(p ssa.Value) bool {
	switch p := p.(type) {
	case *ssa.FieldAddr:
		if _, ok := g.c.kernelStruct(p.X.Type().Underlying().(*types.Pointer).Elem()); ok {
			return true
		}
		return g.throughKernel(p.X)
	case *ssa.IndexAddr:
		return g.throughKernel(p.X)
	}
	return false
}

// memberName returns the kernel name of a field of a //bpf:kernel struct:
// its `bpf:"name"` tag, or the Go name in snake_case.
func memberName(st *types.Struct, i int) string {
	if tag := reflect.StructTag(st.Tag(i)).Get("bpf"); tag != "" {
		return tag
	}
	return snake(st.Field(i).Name())
}

func snake(s string) string {
	var b strings.Builder
	rs := []rune(s)
	for i, r := range rs {
		if unicode.IsUpper(r) && i > 0 {
			prev := rs[i-1]
			nextLower := i+1 < len(rs) && unicode.IsLower(rs[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
				b.WriteByte('_')
			}
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

func (g *fgen) fieldOffset(st *types.Struct, field int) int64 {
	fields := make([]*types.Var, st.NumFields())
	for i := range fields {
		fields[i] = st.Field(i)
	}
	return g.c.sizes.Offsetsof(fields)[field]
}

// addIndexes adds the run-time indexes of a to the pointer in r, checking
// each against its array's bounds. It may clobber R4.
//
// A packet pointer is only followed by the verifier while it cannot have
// moved too far, see pktReach. more is how far beyond the index a packet
// access reaches.
func (g *fgen) addIndexes(a addr, r asm.Register, more int64) {
	for _, ix := range a.idx {
		i := g.use(ix.v, asm.R4)
		if ix.n >= 0 {
			// Go's bounds check; it also gives the verifier the range.
			g.emit(asm.JGE.Imm(i, int32(ix.n), g.panicLabel()))
		} else if a.kind == aPkt {
			g.emit(asm.JGT.Imm(i, int32(g.pktReach(a.base)-a.off-more), g.panicLabel()))
		}
		if ix.scale != 1 {
			if i != asm.R4 {
				g.emit(asm.Mov.Reg(asm.R4, i))
			}
			g.emit(asm.Mul.Imm(asm.R4, int32(ix.scale)))
			i = asm.R4
		}
		g.emit(asm.Add.Reg(r, i))
	}
}

// ea makes the memory at a addressable and returns the register and offset
// to use. size is the number of bytes about to be accessed. It clobbers
// R0, R4 and R5 at most; the base it returns is R10, a home register or R0.
func (g *fgen) ea(a addr, size int64) (asm.Register, int16) {
	if a.kernel {
		g.errorf("kernel memory can only be read, one field at a time")
		return asm.R10, -8
	}
	if a.off < math.MinInt16 || a.off+size > math.MaxInt16 {
		if a.kind != aGlobal {
			g.errorf("offset %d is too large for a BPF memory access", a.off)
			a.off = 0
		}
	}
	off := int16(a.off)
	switch a.kind {
	case aPkt:
		// Go's bounds check becomes the packet bounds check the verifier
		// insists on: if ptr+off+size > data_end, panic.
		//
		// A slice with a length of its own (pkt[2:6]) is checked against
		// that as well, which is Go's check proper.
		l := g.loc(a.base)
		cut := g.sk(a.base) != sPkt
		g.emit(asm.LoadMem(asm.R0, asm.R10, l.off, asm.DWord))
		if len(a.idx) > 0 {
			if ix := a.idx[0]; cut && ix.n < 0 && ix.scale == 1 {
				// An index nothing is known about, the result of a
				// search for example: held against the length before
				// it moves the pointer, the verifier knows how far
				// that is. Past 64k it gives up on a packet pointer.
				i := g.use(ix.v, asm.R4)
				g.third(asm.R5, l)
				g.emit(asm.JGE.Reg(i, asm.R5, g.panicLabel()))
			}
			g.addIndexes(a, asm.R0, a.off+size)
			if cut {
				// How far into the slice the access ends, as a number.
				g.emit(asm.Mov.Reg(asm.R4, asm.R0))
				g.emit(asm.LoadMem(asm.R5, asm.R10, l.off, asm.DWord))
				g.emit(asm.Sub.Reg(asm.R4, asm.R5))
				g.emit(asm.Add.Imm(asm.R4, int32(a.off+size)))
				g.third(asm.R5, l)
				g.emit(asm.JGT.Reg(asm.R4, asm.R5, g.panicLabel()))
			}
		} else if g.pktChecked[a.base] >= a.off+size {
			// An earlier access in this block already proved these bytes
			// are inside the packet.
			return asm.R0, off
		} else {
			g.pktChecked[a.base] = a.off + size
			if cut {
				g.third(asm.R5, l)
				g.emit(asm.JLT.Imm(asm.R5, int32(a.off+size), g.panicLabel()))
			}
		}
		g.emit(asm.Mov.Reg(asm.R4, asm.R0))
		g.emit(asm.Add.Imm(asm.R4, int32(a.off+size)))
		g.emit(asm.LoadMem(asm.R5, asm.R10, l.off+8, asm.DWord))
		g.emit(asm.JGT.Reg(asm.R4, asm.R5, g.panicLabel()))
		return asm.R0, off
	case aMem:
		if nilSlice(a.base) {
			g.emit(asm.Ja.Label(g.panicLabel())) // indexing a nil slice
			return asm.R10, -8
		}
		// An access may cover more than the one element: two bytes of a
		// []byte read as a number, for example.
		extra := (a.off+size+a.es-1)/a.es - 1
		i := asm.R4
		if a.elem != nil {
			i = g.use(a.elem, asm.R4)
		}
		g.memElem(g.loc(a.base), g.zeroLo(a.base), a.elem != nil, i, a.elemN, max(extra, 0), a.es)
	case aFrame:
		if len(a.idx) == 0 {
			return asm.R10, off
		}
		g.emit(asm.Mov.Reg(asm.R0, asm.R10))
	case aGlobal:
		// A direct pointer into the global data map.
		g.emit(asm.LoadMapValue(asm.R0, 0, uint32(a.off)).WithReference(DataMap))
		off = 0
		if len(a.idx) == 0 {
			return asm.R0, 0
		}
	default:
		if len(a.idx) == 0 {
			if h, ok := g.homes[a.base]; ok {
				return h, off
			}
			g.reg(a.base, asm.R0)
			return asm.R0, off
		}
		g.reg(a.base, asm.R0)
	}
	g.addIndexes(a, asm.R0, 0)
	return asm.R0, off
}

// kernelPtr computes the kernel address a into r. The offsets of kernel
// struct fields are not known here: the add instruction is recorded as a
// relocation and patched from the running kernel's BTF at load time.
func (g *fgen) kernelPtr(a addr, r asm.Register) {
	if a.kind != aPtr {
		g.errorf("a //bpf:kernel struct can only be used through a pointer into the kernel")
		return
	}
	g.reg(a.base, r)
	g.addIndexes(a, r, 0)
	g.e.relos = append(g.e.relos, rt.Relo{Insn: len(g.e.insns), Fields: a.relo})
	g.emit(asm.Add.Imm(r, int32(a.off)))
}

// typed reports whether the pointer v is known to the verifier as a pointer
// to a kernel struct (a BTF pointer). That is the case in fentry, fexit and
// tp_btf programs for the program's arguments, for the current task, and for
// pointers loaded from fields of such pointers. Anything else, such as a
// function parameter or an address built from an integer, is not.
func (g *fgen) typed(v ssa.Value) bool {
	if t, ok := g.typedMemo[v]; ok {
		return t
	}
	g.typedMemo[v] = true // a loop variable is typed if what enters the loop is
	t := false
	switch v := v.(type) {
	case *ssa.Call:
		if callee := v.Common().StaticCallee(); callee != nil {
			origin := callee
			if o := callee.Origin(); o != nil {
				origin = o
			}
			switch origin.RelString(nil) {
			case BPFPkg + ".Arg", BPFPkg + ".CurrentTask":
				t = g.c.btfProg
			}
			// A kernel function returns a pointer the verifier knows
			// the type of, in any kind of program.
			if _, kfunc := g.c.kfuncs[origin]; kfunc {
				if ptr, ok := v.Type().Underlying().(*types.Pointer); ok {
					_, t = g.c.kernelStruct(ptr.Elem())
				}
			}
		}
	case *ssa.UnOp:
		t = v.Op == token.MUL && isPointer(v.Type()) && g.direct(g.addrOf(v.X))
	case *ssa.ChangeType:
		t = g.typed(v.X)
	case *ssa.Phi:
		t = true
		for _, e := range v.Edges {
			t = t && g.typed(e)
		}
		if !t {
			// Forget what was concluded while assuming this phi was typed.
			clear(g.typedMemo)
		}
	}
	g.typedMemo[v] = t
	return t
}

// direct reports whether the kernel memory at a can be read with a load
// instruction instead of bpf_probe_read_kernel.
func (g *fgen) direct(a addr) bool {
	return a.kernel && a.kind == aPtr && len(a.idx) == 0 && g.typed(a.base)
}

// kernelLoad reads v from kernel memory with bpf_probe_read_kernel. A bad
// pointer reads as zero where Go would panic.
func (g *fgen) kernelLoad(v ssa.Value, a addr) {
	size := g.memSize(v.Type())
	if g.kindOf(v.Type()) == kScalar && g.direct(a) {
		// The verifier knows what this pointer points to, so the field
		// is a plain load. Its offset is filled in at load time.
		base := g.use(a.base, asm.R0)
		d := g.out(v, asm.R1)
		g.e.relos = append(g.e.relos, rt.Relo{Insn: len(g.e.insns), Fields: a.relo, Offset: true})
		g.emit(asm.LoadMem(d, base, int16(a.off), asmSize(size)))
		if _, signed := g.intInfo(v.Type()); signed {
			g.norm(d, v.Type())
		}
		g.set(v, d)
		return
	}
	var dst loc
	switch g.kindOf(v.Type()) {
	case kScalar:
		dst = g.temp(8)
		g.emit(storeImm(dst.off, 0))
	case kAgg:
		dst = g.loc(v)
	default:
		g.errorf("%s", why(v.Type()))
		return
	}
	g.kernelPtr(a, asm.R3)
	g.emit(asm.Mov.Reg(asm.R1, asm.R10))
	g.emit(asm.Add.Imm(asm.R1, int32(dst.off)))
	g.emit(asm.Mov.Imm(asm.R2, int32(size)))
	g.emit(asm.FnProbeReadKernel.Call())
	if g.kindOf(v.Type()) == kScalar {
		d := g.out(v, asm.R1)
		g.emit(asm.LoadMem(d, asm.R10, dst.off, asm.DWord))
		if _, signed := g.intInfo(v.Type()); signed {
			g.norm(d, v.Type())
		}
		g.set(v, d)
	}
}

func isAddr(v ssa.Value) bool {
	switch v.(type) {
	case *ssa.Alloc, *ssa.FieldAddr, *ssa.IndexAddr, *ssa.Global, *ssa.SliceToArrayPointer:
		return true
	}
	_, ok := ptrCast(v)
	return ok
}

// ptrCast recognises a conversion between pointer types through
// unsafe.Pointer applied to an address, as in
//
//	eth := (*ethhdr)(unsafe.Pointer(&pkt[0]))
//
// and returns the address being converted. Such a conversion is not
// computed: eth stays "the packet at offset 0", so that eth.proto becomes a
// bounds-checked packet access like pkt[12] would be.
func ptrCast(v ssa.Value) (ssa.Value, bool) {
	c, ok := v.(*ssa.Convert)
	if !ok || !ptrLike(c.Type()) || !ptrLike(c.X.Type()) || !isAddr(c.X) {
		return nil, false
	}
	return c.X, true
}

func ptrLike(t types.Type) bool {
	switch u := t.Underlying().(type) {
	case *types.Pointer:
		return true
	case *types.Basic:
		return u.Kind() == types.UnsafePointer
	}
	return false
}

// ---- moving values --------------------------------------------------------

// use returns a register holding the scalar v: its home register if it has
// one, otherwise scratch, loaded. For an address it may clobber R0, R4, R5.
func (g *fgen) use(v ssa.Value, scratch asm.Register) asm.Register {
	switch v := v.(type) {
	case *ssa.Const:
		if !word(g.kindOf(v.Type())) {
			g.errorf("%s", why(v.Type()))
		}
		g.movImm(scratch, g.constVal(v))
		return scratch
	case *ssa.Function, *ssa.Builtin:
		g.errorf("a function can only be called or passed to a function in BPF: it cannot be stored, returned or chosen at run time")
		return scratch
	}
	if h, ok := g.homes[v]; ok {
		return h
	}
	if isAddr(v) {
		a := g.addrOf(v)
		if a.kernel {
			g.kernelPtr(a, scratch)
			return scratch
		}
		// A pointer into the packet that is used as a value, for example
		// passed to a function, is checked for the whole of what it
		// points to.
		size := int64(0)
		if ptr, ok := v.Type().Underlying().(*types.Pointer); ok && a.kind == aPkt {
			size = g.memSize(ptr.Elem())
		}
		base, off := g.ea(a, size)
		if base != scratch {
			g.emit(asm.Mov.Reg(scratch, base))
		}
		if off != 0 {
			g.emit(asm.Add.Imm(scratch, int32(off)))
		}
		return scratch
	}
	if k := g.kindOf(v.Type()); k != kScalar {
		if _, inner := g.innerOf(v); !inner {
			g.errorf("%s", why(v.Type()))
			return scratch
		}
	}
	g.emit(asm.LoadMem(scratch, asm.R10, g.loc(v).off, asm.DWord))
	return scratch
}

// reg puts the scalar v into r.
func (g *fgen) reg(v ssa.Value, r asm.Register) {
	if x := g.use(v, r); x != r {
		g.emit(asm.Mov.Reg(r, x))
	}
}

// out returns the register in which to compute v: its home, or scratch.
func (g *fgen) out(v ssa.Value, scratch asm.Register) asm.Register {
	if h, ok := g.homes[v]; ok {
		return h
	}
	return scratch
}

// set makes r the value of v.
func (g *fgen) set(v ssa.Value, r asm.Register) {
	if h, ok := g.homes[v]; ok {
		if h != r {
			g.emit(asm.Mov.Reg(h, r))
		}
		return
	}
	g.emit(asm.StoreMem(asm.R10, g.loc(v).off, r, asm.DWord))
}

// mem returns where the in-memory form of v can be read: a base register and
// an offset. A value that lives in a register, or a constant, is first
// written to a temporary slot.
func (g *fgen) mem(v ssa.Value) (asm.Register, int16) {
	if g.elide[v] {
		u := v.(*ssa.UnOp)
		return g.ea(g.addrOf(u.X), g.memSize(v.Type()))
	}
	if c, ok := v.(*ssa.Const); ok {
		// Zero-valued structs arrive here too.
		l := g.temp(max(g.slotSize(c.Type()), 8))
		if g.kindOf(c.Type()) != kScalar {
			g.zero(l)
		} else if n := g.constVal(c); fits32(n) {
			g.emit(storeImm(l.off, n))
		} else {
			g.emit(asm.LoadImm(asm.R5, n, asm.DWord))
			g.emit(asm.StoreMem(asm.R10, l.off, asm.R5, asm.DWord))
		}
		return asm.R10, l.off
	}
	if h, ok := g.homes[v]; ok {
		l := g.temp(8)
		g.emit(asm.StoreMem(asm.R10, l.off, h, asm.DWord))
		return asm.R10, l.off
	}
	if isAddr(v) {
		g.errorf("a pointer cannot be stored in a map or sent on a channel in BPF")
		return asm.R10, -8
	}
	return asm.R10, g.loc(v).off
}

// ptrTo puts a pointer to the in-memory form of v into r, for use as a map
// key, a map value or ring buffer data.
func (g *fgen) ptrTo(v ssa.Value, r asm.Register) {
	base, off := g.mem(v)
	if base != r {
		g.emit(asm.Mov.Reg(r, base))
	}
	if off != 0 {
		g.emit(asm.Add.Imm(r, int32(off)))
	}
}

// storeImm stores a 64 bit immediate into the frame.
func storeImm(off int16, v int64) asm.Instruction {
	return asm.Instruction{OpCode: asm.StoreImmOp(asm.DWord), Dst: asm.R10, Offset: off, Constant: v}
}

func (g *fgen) zero(l loc) {
	for i := 0; i < l.size; i += 8 {
		g.emit(storeImm(l.off+int16(i), 0))
	}
}

// zeroArray is zero for an array, or what has one in it: memory that gets
// written in part, through a pointer the verifier knows a range for and not
// the place of.
//
// The verifier keeps a word of the stack that was stored whole as a saved
// register, a zero included. A write through such a pointer undoes that for
// the bytes it may reach and for no others, and if those are the first bytes
// of the word and not all of it, the verifier refuses to read the word
// afterwards: "invalid read from stack". Two stores of half a word, the
// second of which is not at the start of the word, leave plain bytes behind.
func (g *fgen) zeroArray(l loc) {
	for i := 0; i < l.size; i += 8 {
		for _, half := range []int16{0, 4} {
			g.emit(asm.Instruction{OpCode: asm.StoreImmOp(asm.Word), Dst: asm.R10, Offset: l.off + int16(i) + half})
		}
	}
}

// plainBytes follows a store of n bytes at base+off, the address a, when
// that is in a local variable with an array in it. A store at the start of
// a word of the stack makes the verifier keep what was stored as a saved
// register, which is what zeroArray avoids; a byte of the word read and put
// back, not at its start, makes all of the word plain bytes again. It uses
// R5.
func (g *fgen) plainBytes(a addr, base asm.Register, off int16, n int64) {
	if !a.plain || base != asm.R10 {
		return
	}
	for at := int64(off); at < int64(off)+n; at++ {
		if at%8 == 0 {
			g.emit(asm.LoadMem(asm.R5, asm.R10, int16(at)+1, asm.Byte))
			g.emit(asm.StoreMem(asm.R10, int16(at)+1, asm.R5, asm.Byte))
		}
	}
}

// hasPointer reports whether a value of type t has a pointer in it.
func hasPointer(t types.Type) bool {
	if isNetip(t) {
		return false
	}
	switch u := t.Underlying().(type) {
	case *types.Array:
		return hasPointer(u.Elem())
	case *types.Struct:
		for i := range u.NumFields() {
			if hasPointer(u.Field(i).Type()) {
				return true
			}
		}
		return false
	case *types.Basic:
		return u.Kind() == types.UnsafePointer
	}
	return true // pointers, and what is not a plain value
}

// hasArray reports whether a value of type t has an array in it.
func hasArray(t types.Type) bool {
	switch u := t.Underlying().(type) {
	case *types.Array:
		return true
	case *types.Struct:
		for i := range u.NumFields() {
			if hasArray(u.Field(i).Type()) {
				return true
			}
		}
	}
	return false
}

// zeroMem stores n zero bytes at base+off. As in copyMem, a store is no wider
// than the alignment of its address allows; align is what is known about
// memory that is not this function's frame.
func (g *fgen) zeroMem(base asm.Register, off int16, n, align int64) {
	for i := int64(0); i < n; {
		step := min(align, lowbit(i))
		if base == asm.R10 {
			step = lowbit(int64(off) + i)
		}
		for step > n-i {
			step /= 2
		}
		g.emit(asm.Instruction{OpCode: asm.StoreImmOp(asmSize(step)), Dst: base, Offset: off + int16(i)})
		i += step
	}
}

// mapValue reports whether the pointer p is the result of a map lookup, and
// so points into a map value.
func (g *fgen) mapValue(p ssa.Value) bool {
	switch p := p.(type) {
	case *ssa.Lookup:
		return true
	case *ssa.Extract:
		_, ok := p.Tuple.(*ssa.Lookup)
		return ok
	}
	return false
}

// lowbit returns the largest power of two, at most 8, that divides n.
func lowbit(n int64) int64 {
	for _, a := range []int64{8, 4, 2} {
		if n%a == 0 {
			return a
		}
	}
	return 1
}

// copyMem copies n bytes using R5 as the temporary. The verifier insists on
// aligned stack accesses, so each step is no wider than the alignment of both
// addresses: exact for frame offsets, and align (the alignment of the type
// being copied) for memory behind a pointer.
func (g *fgen) copyMem(dst asm.Register, dstOff int16, src asm.Register, srcOff int16, n, align int64) {
	alignAt := func(base asm.Register, off int16, i int64) int64 {
		if base == asm.R10 {
			return lowbit(int64(off) + i)
		}
		return min(align, lowbit(i))
	}
	for i := int64(0); i < n; {
		step := min(alignAt(dst, dstOff, i), alignAt(src, srcOff, i))
		for step > n-i {
			step /= 2
		}
		g.emit(asm.LoadMem(asm.R5, src, srcOff+int16(i), asmSize(step)))
		g.emit(asm.StoreMem(dst, dstOff+int16(i), asm.R5, asmSize(step)))
		i += step
	}
}

// copyTo copies the value src into the frame location dst.
func (g *fgen) copyTo(dst loc, src ssa.Value) {
	switch g.kindOf(src.Type()) {
	case kScalar:
		if n, ok := g.imm(src); ok {
			g.emit(storeImm(dst.off, int64(n)))
			return
		}
		g.emit(asm.StoreMem(asm.R10, dst.off, g.use(src, asm.R1), asm.DWord))
	case kSlice:
		if nilSlice(src) {
			g.zero(dst)
			return
		}
		if g.stackSlice(src) {
			return
		}
		g.copyMem(asm.R10, dst.off, asm.R10, g.loc(src).off, 8*sliceWords, 8)
	case kAgg:
		base, off := g.mem(src)
		g.copyMem(asm.R10, dst.off, base, off, g.memSize(src.Type()), g.alignOf(src.Type()))
	case kNone:
	default:
		g.errorf("%s", why(src.Type()))
	}
}

// assign gives dst the value of src.
func (g *fgen) assign(dst, src ssa.Value) {
	if h, ok := g.homes[dst]; ok {
		g.reg(src, h)
		return
	}
	g.copyTo(g.loc(dst), src)
}

// ---- function body --------------------------------------------------------

func (g *fgen) run() {
	f := g.f
	start := len(g.e.insns)
	defer func() { // once the code is all there
		g.e.forward(start)
		g.e.copies(start)
	}()
	defer g.clearFuncs() // behind the function, and behind the bodies of its map loops
	g.prepare()
	g.allocRegs()
	if len(g.each) == 0 {
		// The body of a map loop is compiled after the code that
		// follows the loop, which is not the order that planReuse
		// frees stack space in.
		g.planReuse()
	}

	g.pos = f.Pos()
	g.e.funcs = append(g.e.funcs, g.funcInfo())
	g.e.label(g.name)
	if len(g.each) > 0 {
		// R6-R8 are stored for the body of a map loop whether a value
		// lives in them yet or not, and the verifier wants to know
		// what is stored.
		for _, r := range eachRegs {
			g.emit(asm.Mov.Imm(r, 0))
		}
	}
	// Take the parameters. Each is one machine word, or three for a slice;
	// a struct or array arrives as a pointer to the caller's copy and is
	// copied into this frame, which gives it Go's value semantics. Up to
	// five words come in R1-R5. When there are more, R1-R4 carry the first
	// four and R5 points to a block in the caller's frame with the rest.
	if g.entry && g.resultsViaPtr(f.Signature) {
		g.c.errorf(f.Pos(), "a BPF program returns a single integer")
	}
	g.viaPtr = !g.entry && g.c.resultPtr(g, f)
	type word struct {
		p    ssa.Value // a parameter, or a variable a function literal uses
		k    kind
		part int16 // which word of the parameter
		rec  bool  // the pointer to the caller's panic state, for recover
	}
	var words []word
	if g.viaPtr {
		words = append(words, word{})
	}
	for _, p := range f.Params {
		if _, ok := g.c.slot(f, g.pk, p); ok {
			// A function: this variant is for one, and nothing is passed.
			continue
		}
		switch k := g.kindOf(p.Type()); k {
		case kScalar, kAgg:
			words = append(words, word{p: p, k: k})
		case kSlice:
			for part := range int16(sliceWords) {
				words = append(words, word{p: p, k: k, part: part})
			}
		default:
			g.c.errorf(p.Pos(), "parameter %s: %s", p.Name(), why(p.Type()))
		}
	}
	// A function literal gets the variables it uses of the functions
	// around it as further parameters: a pointer to each. See closures.go.
	// And the variables of the literals it was given: see funcvals.go.
	// What a method value brings is the value it is a method of, which
	// can be a struct.
	for _, v := range append(g.c.ownVars(f, g.pk), g.c.hidden(f, g.pk)...) {
		switch k := g.kindOf(v.Type()); k {
		case kScalar, kAgg:
			words = append(words, word{p: v, k: k})
		default:
			g.c.errorf(f.Pos(), "%s: %s", v.Name(), why(v.Type()))
		}
	}
	if g.c.recovers(f) && !g.entry {
		words = append(words, word{rec: true})
	}
	inRegs := len(words)
	var block loc
	if len(words) > 5 {
		inRegs = 4
		block = g.alloc(8)
		g.emit(asm.StoreMem(asm.R10, block.off, asm.R5, asm.DWord))
	}
	take := func(w word, r asm.Register) {
		switch {
		case w.rec:
			g.recArg = g.alloc(8)
			g.emit(asm.StoreMem(asm.R10, g.recArg.off, r, asm.DWord))
		case w.p == nil: // the hidden result pointer
			g.retPtr = g.alloc(8)
			g.emit(asm.StoreMem(asm.R10, g.retPtr.off, r, asm.DWord))
		case w.k == kScalar:
			if g.c.globalFn[f] && !isPointer(w.p.Type()) {
				// All the kernel knows of a number passed to a global
				// function is that it is a number.
				g.norm(r, w.p.Type())
			}
			g.set(w.p, r)
		case w.k == kSlice:
			g.emit(asm.StoreMem(asm.R10, g.loc(w.p).off+8*w.part, r, asm.DWord))
		}
	}
	if g.c.globalFn[f] {
		g.globalParams(len(words))
	}
	for i, w := range words[:inRegs] {
		take(w, asm.R1+asm.Register(i))
	}
	// Copy the structs after the other words are safe, highest register
	// first: copying uses R5 as its temporary.
	for i := inRegs - 1; i >= 0; i-- {
		if w := words[i]; w.k == kAgg {
			src := asm.R1 + asm.Register(i)
			if src == asm.R5 {
				g.emit(asm.Mov.Reg(asm.R0, asm.R5))
				src = asm.R0
			}
			g.copyMem(asm.R10, g.loc(w.p).off, src, 0, g.memSize(w.p.Type()), g.alignOf(w.p.Type()))
		}
	}
	for i, w := range words[inRegs:] {
		g.emit(asm.LoadMem(asm.R0, asm.R10, block.off, asm.DWord))
		g.emit(asm.LoadMem(asm.R1, asm.R0, int16(8*i), asm.DWord))
		if w.k == kAgg {
			g.copyMem(asm.R10, g.loc(w.p).off, asm.R1, 0, g.memSize(w.p.Type()), g.alignOf(w.p.Type()))
		} else {
			take(w, asm.R1)
		}
	}
	for _, s := range g.defers {
		g.emit(storeImm(s.flag.off, 0))
	}
	g.recoverSetup()
	g.timerEntry()
	for _, r := range g.loops {
		g.emit(storeImm(r.flag.off, 0))
	}
	g.stringConsts()

	// The blocks, without the bodies of loops over maps: those become
	// functions of their own, after this one.
	var blocks []*ssa.BasicBlock
	for _, b := range f.Blocks {
		inBody := false
		for _, l := range g.each {
			inBody = inBody || l.body[b]
		}
		// f.Recover is where Go continues after a panic that a deferred
		// call recovered from; nothing else gets there.
		if (b != f.Recover || g.recovered) && !inBody && !g.dead[b] {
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
	type span struct{ from, to int }
	var bodies []span
	for _, l := range g.each {
		from := len(g.e.insns)
		g.eachBody(l)
		bodies = append(bodies, span{from, len(g.e.insns)})
		g.eachLeft(l)
	}
	defer func() {
		for _, bodie := range slices.Backward(bodies) {
			g.e.toEnd(bodie.from, bodie.to)
		}
	}()
	g.unlockStubs()
	if len(g.defers) > 0 {
		g.runDefers() // before the panic exit: a deferred call can panic too
	}
	if g.panics {
		// Where Go would panic, the program ends with result 0, or with
		// -EPERM if it is a security hook. A called
		// function reports the panic to its caller with a non-zero R0, and
		// the caller passes it on. Deferred calls run first, as in Go.
		if !g.entry && !g.c.mayPanic(g.f) {
			g.c.errorf(g.f.Pos(), "internal error: %s can panic but was not expected to", g.name)
		}
		g.e.label(g.name + ".panic")
		if g.recovered {
			g.emit(storeImm(g.state.off, 1)) // for a deferred call to ask about
		}
		g.loopLeave(nil)
		if len(g.defers) > 0 {
			g.emit(storeImm(g.retVal.off, 0)) // no return to go back to
			g.emit(asm.Ja.Label(g.exitLabel()))
		} else {
			g.emit(asm.Mov.Imm(asm.R0, int32(g.panicStatus())))
			g.emit(asm.Return())
		}
	}
}

// block compiles one basic block. g.next is the block laid out after it.
func (g *fgen) block(b *ssa.BasicBlock) {
	g.pktChecked = map[ssa.Value]int64{}
	g.e.label(fmt.Sprintf("%s.b%d", g.name, b.Index))
	g.loopLeave(b)
	g.pktLong(b)
	g.phiArrive(b)
	for n, ins := range b.Instrs {
		if _, ok := ins.(*ssa.Phi); ok {
			continue
		}
		// Instructions without a position of their own (jumps, phi
		// moves) belong to the line before them.
		if p := ins.Pos(); p.IsValid() {
			g.pos = p
		}
		if n == len(b.Instrs)-1 {
			g.loopEnter(b)
		}
		g.instr(ins)
		g.release(ins)
	}
}

// phiArrive finishes the phi assignments of b that went through a
// temporary on the edge into it.
func (g *fgen) phiArrive(b *ssa.BasicBlock) {
	for _, ins := range b.Instrs {
		p, ok := ins.(*ssa.Phi)
		if !ok {
			break
		}
		if tmp, ok := g.phiTmp[p]; ok {
			if h, ok := g.homes[p]; ok {
				g.emit(asm.LoadMem(h, asm.R10, tmp.off, asm.DWord))
			} else {
				g.copyMem(asm.R10, g.loc(p).off, asm.R10, tmp.off, int64(tmp.size), 8)
			}
		}
	}
}

// ret is the end of the function: value puts what it returns in R0.
func (g *fgen) ret(value func()) {
	g.loopLeave(nil)
	value()
	g.emit(asm.Return())
}

// panicStatus is what the function returns where Go would panic: 0 from
// the program, or -EPERM if it is a security hook, and 1 from a called
// function, which tells its caller, who passes it on.
func (g *fgen) panicStatus() int64 {
	if g.entry {
		return g.c.panicResult
	}
	return 1
}

// mayPanic reports whether fn contains anything that can panic at run time:
// an index or slice operation that needs a bounds check, a division by a
// variable, an explicit panic, or a call to a function that may panic. Such
// a function uses R0 to tell its caller whether it panicked.
func (c *compiler) mayPanic(fn *ssa.Function) bool {
	if p, ok := c.panicky[fn]; ok {
		return p
	}
	c.panicky[fn] = true // recursion: assume the worst
	p := c.globalFn[fn] && c.nilChecked(fn)
	for _, b := range fn.Blocks {
		for _, ins := range b.Instrs {
			switch ins := ins.(type) {
			case *ssa.Panic, *ssa.Slice:
				p = true
			case *ssa.Next:
				// A loop over a map: its body is not looked at here.
				// One over a string calls StringNext, which indexes.
				p = true
			case *ssa.If:
				// A range loop with more rounds than the kernel allows.
				if r := rangeLoopAt(b); r != nil {
					if _, isConst := r.bound.(*ssa.Const); !isConst {
						p = true
					}
				}

			case *ssa.MapUpdate:
				// Through a map out of a map of maps, which can be nil.
				if _, direct := ins.Map.(*ssa.UnOp); !direct {
					p = true
				}
			case *ssa.IndexAddr:
				_, isConst := ins.Index.(*ssa.Const)
				p = p || isSlice(ins.X.Type()) || !isConst
			case *ssa.Index:
				_, isConst := ins.Index.(*ssa.Const)
				p = p || !isConst || isString(ins.X.Type())
			case *ssa.BinOp:
				_, isConst := ins.Y.(*ssa.Const)
				p = p || (ins.Op == token.QUO || ins.Op == token.REM) && !isConst
			case *ssa.TypeAssert:
				p = p || !ins.CommaOk
			case *ssa.SliceToArrayPointer:
				p = true
			case *ssa.Defer:
				// A deferred call that panics makes this function panic.
				if callee := c.static(ins.Common()); c.ours(callee) {
					p = p || c.mayPanic(callee)
				} else if callee == nil {
					p = true // a function that was passed in: who knows
				}
			case *ssa.Call:
				if b, ok := ins.Common().Value.(*ssa.Builtin); ok && b.Name() == "copy" {
					p = true
				}
				callee := c.static(ins.Common())
				if callee == nil {
					if _, ok := ins.Common().Value.(*ssa.Builtin); !ok {
						p = true // a function that was passed in: who knows
					}
					continue
				}
				origin := callee
				if o := callee.Origin(); o != nil {
					origin = o
				}
				if _, ok := intrinsics[origin.RelString(nil)]; ok {
					// Reading the packet through encoding/binary is
					// bounds-checked.
					p = p || origin.Pkg != nil && origin.Pkg.Pkg.Path() == "encoding/binary"
					// The smallest and largest of nothing.
					p = p || origin.RelString(nil) == "slices.Min" || origin.RelString(nil) == "slices.Max"
					// A timer that is nil.
					p = p || origin.Pkg != nil && origin.Pkg.Pkg.Path() == "time" && origin.Name() != "Nanoseconds" && origin.Name() != "Microseconds" && origin.Name() != "Milliseconds"
				} else if c.ours(callee) {
					p = p || c.mayPanic(callee)
				}
			}
		}
	}
	c.panicky[fn] = p
	return p
}

// resultPtr reports whether fn leaves its results in the caller's frame,
// through a hidden pointer argument, instead of in R0. That is the case
// when the results do not fit a register (several results, a struct, an
// array or a slice), and when the function may panic, because R0 then
// carries the panic status.
func (c *compiler) resultPtr(g *fgen, fn *ssa.Function) bool {
	if g.resultsViaPtr(fn.Signature) {
		return true
	}
	return fn.Signature.Results().Len() > 0 && c.mayPanic(fn)
}

// resultsViaPtr reports whether the results of a function with this
// signature do not fit in R0.
func (g *fgen) resultsViaPtr(sig *types.Signature) bool {
	res := sig.Results()
	if res.Len() > 1 {
		return true
	}
	if res.Len() == 1 {
		k := g.kindOf(res.At(0).Type())
		return k == kAgg || k == kSlice
	}
	return false
}

// returnViaPtr stores the results of a return statement through the hidden
// result pointer, in the layout the caller uses for the call's value.
func (g *fgen) returnViaPtr(v *ssa.Return) {
	off := int16(0)
	for i, res := range v.Results {
		t := res.Type()
		switch g.kindOf(t) {
		case kScalar:
			val := g.use(res, asm.R1)
			g.emit(asm.LoadMem(asm.R2, asm.R10, g.retPtr.off, asm.DWord))
			g.emit(asm.StoreMem(asm.R2, off, val, asm.DWord))
		case kAgg:
			base, boff := g.mem(res)
			g.emit(asm.LoadMem(asm.R2, asm.R10, g.retPtr.off, asm.DWord))
			g.copyMem(asm.R2, off, base, boff, g.memSize(t), g.alignOf(t))
		case kSlice:
			g.emit(asm.LoadMem(asm.R2, asm.R10, g.retPtr.off, asm.DWord))
			if nilSlice(res) {
				for w := range int16(sliceWords) {
					g.emit(asm.Instruction{OpCode: asm.StoreImmOp(asm.DWord), Dst: asm.R2, Offset: off + 8*w})
				}
			} else if g.si.alias[i] >= 0 && g.si.results[i] == sMem {
				// The array is the caller's own (see sliceInfo): only
				// the range goes back.
				g.emit(asm.Instruction{OpCode: asm.StoreImmOp(asm.DWord), Dst: asm.R2, Offset: off})
				g.copyMem(asm.R2, off+8, asm.R10, g.loc(res).off+8, 16, 8)
			} else {
				g.copyMem(asm.R2, off, asm.R10, g.loc(res).off, 8*sliceWords, 8)
			}
		case kNone:
		default:
			g.errorf("%s", why(t))
		}
		off += int16(g.slotSize(t))
	}
}

// funcInfo describes the function for the kernel: its name and one
// parameter per machine word.
func (g *fgen) funcInfo() rt.Func {
	fn := rt.Func{Insn: len(g.e.insns), Name: g.name, Global: g.c.globalFn[g.f]}
	defer func() {
		if g.c.recovers(g.f) && !g.entry {
			fn.Params = append(fn.Params, rt.Param{Name: "panicking", Pointer: true})
		}
	}()
	if !g.entry && g.c.resultPtr(g, g.f) {
		size := 0
		for res := range g.f.Signature.Results().Variables() {
			size += g.slotSize(res.Type())
		}
		fn.Params = append(fn.Params, rt.Param{Name: "results", Pointer: true, Size: size})
	}
	for _, p := range g.f.Params {
		switch g.kindOf(p.Type()) {
		case kAgg:
			fn.Params = append(fn.Params, rt.Param{Name: p.Name(), Pointer: true, Size: int(g.memSize(p.Type()))})
		case kScalar:
			pa := rt.Param{Name: p.Name(), Pointer: isPointer(p.Type())}
			if fn.Global && pa.Pointer {
				if g.c.isCtx(p.Type()) {
					pa.Ctx = cmp.Or(g.c.ctxName, "void")
				} else {
					pa.Size = int(g.memSize(p.Type().Underlying().(*types.Pointer).Elem()))
				}
			}
			fn.Params = append(fn.Params, pa)
		case kSlice:
			if g.sk(p).packet() {
				fn.Params = append(fn.Params,
					rt.Param{Name: p.Name(), Pointer: true},
					rt.Param{Name: p.Name() + "_end", Pointer: true},
					rt.Param{Name: p.Name() + "_len"})
			} else {
				fn.Params = append(fn.Params,
					rt.Param{Name: p.Name(), Pointer: true},
					rt.Param{Name: p.Name() + "_lo"},
					rt.Param{Name: p.Name() + "_hi"})
			}
		}
	}
	for _, v := range append(g.c.ownVars(g.f, g.pk), g.c.hidden(g.f, g.pk)...) {
		fn.Params = append(fn.Params, rt.Param{Name: v.Name(), Pointer: true})
	}
	if len(fn.Params) > 5 {
		// As passed: four words in registers and a pointer to the rest.
		fn.Params = append(fn.Params[:4:4], rt.Param{Name: "more", Pointer: true})
	}
	return fn
}

// prepare decides which loads and comparisons fold into their only use, and
// which phis need a temporary.
func (g *fgen) prepare() {
	g.findPrintfs()
	g.findOrs()
	g.findDefers()
	g.findLocks()
	g.findLoops()
	g.findStrRanges()
	g.findEach()
	g.findTails()
	g.longEnough()
	for _, b := range g.f.Blocks {
		// Phis that read other phis of the same block must be assigned in
		// parallel, through temporaries.
		var phis []*ssa.Phi
		for _, ins := range b.Instrs {
			p, ok := ins.(*ssa.Phi)
			if !ok {
				break
			}
			phis = append(phis, p)
		}
		parallel := false
		for _, p := range phis {
			for _, e := range p.Edges {
				if q, ok := e.(*ssa.Phi); ok && q.Block() == b {
					parallel = true
				}
			}
		}
		if parallel {
			for _, p := range phis {
				g.phiTmp[p] = g.alloc(g.slotSize(p.Type()))
			}
		}

		for i, ins := range b.Instrs {
			switch v := ins.(type) {
			case *ssa.UnOp:
				// x := *p used once, right away: use p's memory directly
				// instead of copying the struct.
				if v.Op != token.MUL || g.kindOf(v.Type()) != kAgg || g.throughKernel(v.X) {
					continue
				}
				refs := v.Referrers()
				if refs == nil || len(*refs) != 1 {
					continue
				}
				user := (*refs)[0]
				if user.Block() != b {
					continue
				}
				switch user.(type) {
				case *ssa.Send, *ssa.MapUpdate, *ssa.Lookup, *ssa.Store, *ssa.Select:
				default:
					continue
				}
				ok := false
				for _, between := range b.Instrs[i+1:] {
					if between == user {
						ok = true
						break
					}
					switch between.(type) {
					case *ssa.Store, *ssa.MapUpdate, *ssa.Call, *ssa.Send, *ssa.Select:
						// might write the memory we would read later
						goto next
					}
				}
				if ok {
					g.elide[v] = true
				}
			case *ssa.BinOp:
				if !isCompare(v.Op) {
					continue
				}
				refs := v.Referrers()
				if refs == nil || len(*refs) != 1 {
					continue
				}
				if br, ok := (*refs)[0].(*ssa.If); ok && br.Block() == b && !isFunc(v.X.Type()) && !isIface(v.X.Type()) {
					g.fused[v] = true
				}
			}
		next:
		}
	}
}

// useSites collects the instructions that read v's storage, looking through
// the values that are computed at their point of use.
func (g *fgen) useSites(v ssa.Value, out *[]ssa.Instruction) {
	refs := v.Referrers()
	if refs == nil {
		return
	}
	for _, r := range *refs {
		switch r := r.(type) {
		case *ssa.DebugRef:
			continue
		case *ssa.MakeInterface:
			if call, ok := g.fwd[r]; ok {
				*out = append(*out, call) // read by the Printf call
				continue
			}
		case *ssa.Store:
			if call, ok := g.fwd[r]; ok {
				*out = append(*out, call) // read by the cmp.Or call
				continue
			}
		case *ssa.FieldAddr, *ssa.SliceToArrayPointer:
			g.useSites(r.(ssa.Value), out)
			continue
		case *ssa.ChangeType:
			if _, same := g.sameSlice(r); same {
				g.useSites(r, out) // its uses are uses of this one
				continue
			}
		case *ssa.Range:
			// A range over a string reads it every round: where the
			// next rune is taken, the string is used.
			for _, next := range *r.Referrers() {
				*out = append(*out, next)
			}
		case *ssa.IndexAddr:
			g.useSites(r, out)
			continue
		case *ssa.Extract:
			g.useSites(r, out)
			continue
		case *ssa.Convert:
			if _, ok := ptrCast(r); ok {
				g.useSites(r, out)
				continue
			}
		case *ssa.UnOp:
			if g.elide[r] {
				g.useSites(r, out)
				continue
			}
		case *ssa.BinOp:
			if g.fused[r] {
				g.useSites(r, out)
				continue
			}
		}
		*out = append(*out, r)
	}
}

// planReuse works out where each stack value is needed for the last time, so
// that its frame space can be handed to later values.
func (g *fgen) planReuse() {
	// The instructions in the order they are laid out, as in allocRegs.
	pos := map[ssa.Instruction]int{}
	bstart := map[*ssa.BasicBlock]int{}
	bend := map[*ssa.BasicBlock]int{}
	var at []ssa.Instruction
	for _, b := range g.f.Blocks {
		bstart[b] = len(at)
		for _, ins := range b.Instrs {
			pos[ins] = len(at)
			at = append(at, ins)
		}
		bend[b] = len(at) - 1
	}
	// lastLive returns the last instruction at which v, defined at
	// instruction def of block defBlock (-1: a parameter), may still be
	// needed: its last use, or the end of the last block of a loop that
	// it lives through.
	lastLive := func(v ssa.Value, defBlock *ssa.BasicBlock, def int, sites []ssa.Instruction) int {
		end := max(def, 0)
		seen := map[*ssa.BasicBlock]bool{}
		var liveOut func(b *ssa.BasicBlock)
		liveOut = func(b *ssa.BasicBlock) {
			if seen[b] {
				return
			}
			seen[b] = true
			end = max(end, bend[b])
			if b == defBlock {
				return
			}
			for _, p := range b.Preds {
				liveOut(p)
			}
		}
		useAt := func(b *ssa.BasicBlock, p int) {
			end = max(end, p)
			if b == defBlock && p >= def {
				return
			}
			for _, pr := range b.Preds {
				liveOut(pr)
			}
		}
		if phi, ok := v.(*ssa.Phi); ok {
			// A phi is written at the end of every predecessor.
			for _, pr := range phi.Block().Preds {
				end = max(end, bend[pr])
			}
		}
		for _, s := range sites {
			if phi, ok := s.(*ssa.Phi); ok {
				for i, e := range phi.Edges {
					if derives(e, v) {
						pr := phi.Block().Preds[i]
						useAt(pr, bend[pr])
					}
				}
				continue
			}
			useAt(s.Block(), pos[s])
		}
		return end
	}
	free := func(v ssa.Value, after int) {
		if after >= 0 && after < len(at) {
			g.freeAfter[at[after]] = append(g.freeAfter[at[after]], v)
		}
	}

	for _, p := range g.f.Params {
		if _, inReg := g.homes[p]; inReg || len(g.f.Blocks) == 0 {
			continue
		}
		var sites []ssa.Instruction
		g.useSites(p, &sites)
		free(p, lastLive(p, g.f.Blocks[0], -1, sites))
	}
	for _, b := range g.f.Blocks {
		for i, ins := range b.Instrs {
			v, ok := ins.(ssa.Value)
			if !ok || g.elide[v] || g.fused[v] {
				continue
			}
			if _, inReg := g.homes[v]; inReg {
				continue
			}
			switch ins.(type) {
			case *ssa.FieldAddr, *ssa.IndexAddr, *ssa.Extract, *ssa.SliceToArrayPointer:
				continue
			}
			if _, ok := ptrCast(v); ok {
				continue
			}
			if _, same := g.sameSlice(v); same {
				continue
			}
			var sites []ssa.Instruction
			g.useSites(v, &sites)
			if _, isAlloc := ins.(*ssa.Alloc); isAlloc {
				// Memory whose address is kept somewhere stays.
				kept := false
				for _, s := range sites {
					kept = kept || !g.keepsNoPointer(s)
				}
				if kept {
					continue
				}
			}
			free(v, lastLive(v, b, bstart[b]+i, sites))
		}
	}
}

// keepsNoPointer reports whether instruction s, which uses the address of a
// local variable, is known not to keep that address beyond itself.
func (g *fgen) keepsNoPointer(s ssa.Instruction) bool {
	switch s := s.(type) {
	case *ssa.UnOp, *ssa.Send, *ssa.Lookup, *ssa.MapUpdate, *ssa.Select:
		return true
	case *ssa.Store:
		return !isAddr(s.Val)
	case *ssa.Call:
		if callee := s.Common().StaticCallee(); callee != nil {
			origin := callee
			if o := callee.Origin(); o != nil {
				origin = o
			}
			_, ok := intrinsics[origin.RelString(nil)]
			return ok
		}
	}
	return false
}

func (g *fgen) release(ins ssa.Instruction) {
	for _, v := range g.freeAfter[ins] {
		if a, ok := v.(*ssa.Alloc); ok {
			if l, ok := g.regions[a]; ok {
				g.giveBack(l)
			}
			continue
		}
		if l, ok := g.locs[v]; ok && l.size > 0 {
			g.giveBack(l)
		}
	}
	for _, l := range g.temps {
		g.giveBack(l)
	}
	g.temps = nil
}

func isCompare(op token.Token) bool {
	switch op {
	case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
		return true
	}
	return false
}

// phiMoves assigns the phis of block to for the edge from -> to. which
// selects between duplicate edges (both branches of an if to one block).
func (g *fgen) phiMoves(from, to *ssa.BasicBlock, which int) {
	idx, seen := -1, 0
	for i, p := range to.Preds {
		if p == from {
			if seen == which {
				idx = i
				break
			}
			seen++
		}
	}
	for _, ins := range to.Instrs {
		p, ok := ins.(*ssa.Phi)
		if !ok {
			break
		}
		if tmp, ok := g.phiTmp[p]; ok {
			g.copyTo(tmp, p.Edges[idx])
		} else {
			g.assign(p, p.Edges[idx])
		}
	}
	g.release(nil) // temporaries of the moves
}

func hasPhi(b *ssa.BasicBlock) bool {
	_, ok := b.Instrs[0].(*ssa.Phi)
	return ok
}

func (g *fgen) instr(ins ssa.Instruction) {
	if g.skip[ins] {
		return
	}
	if l := g.held[ins]; l != nil {
		g.lock = l
		defer func() { g.lock = nil }()
	}
	switch v := ins.(type) {
	case *ssa.DebugRef:
	case *ssa.Alloc:
		if funcCell(v) {
			g.funcVar(v)
			return
		}
		if hasArray(v.Type().Underlying().(*types.Pointer).Elem()) {
			g.zeroArray(g.region(v))
		} else {
			g.zero(g.region(v))
		}
	case *ssa.SliceToArrayPointer:
		// The address is computed where it is used, but that the slice
		// is as long as the array is checked here, as Go does: a write
		// to the first element of an array the slice has no room for
		// is a panic, not a write.
		n := v.Type().Underlying().(*types.Pointer).Elem().Underlying().(*types.Array).Len()
		if n > 0 && g.kindOf(v.X.Type()) == kSlice {
			g.lenInto(v.X)
			g.emit(asm.JLT.Imm(asm.R0, int32(n), g.panicLabel()))
		}
	case *ssa.FieldAddr, *ssa.IndexAddr:
		// computed where used
	case *ssa.UnOp:
		if v.Op == token.MUL && funcCell(v.X) {
			return // the function in a variable: known where it is used
		}
		g.unop(v)
	case *ssa.BinOp:
		if isFunc(v.X.Type()) {
			g.funcCompare(v)
			return
		}
		if isIface(v.X.Type()) {
			g.ifaceCompare(v)
			return
		}
		g.binop(v)
	case *ssa.Store:
		g.store(v)
	case *ssa.Convert:
		if _, ok := ptrCast(v); ok {
			return // computed where used
		}
		if from, to := v.X.Type(), v.Type(); isSlice(from) || isSlice(to) {
			switch {
			case isString(to) && isSlice(from) && g.memSize(elemOf(from)) == 1:
				// string(b) is b: the bytes are not copied.
				g.assign(v, v.X)
			case isString(from):
				g.errorf("a string cannot be converted to a slice in BPF: copy it into an array")
			default:
				g.errorf("only a slice of bytes can be converted to a string in BPF")
			}
			return
		}
		if g.kindOf(v.X.Type()) != kScalar {
			g.errorf("%s", why(v.X.Type()))
			return
		}
		if g.kindOf(v.Type()) != kScalar {
			g.errorf("%s", why(v.Type()))
			return
		}
		d := g.out(v, asm.R1)
		if x := g.use(v.X, asm.R1); x != d {
			g.emit(asm.Mov.Reg(d, x))
		}
		g.norm(d, v.Type())
		g.set(v, d)
	case *ssa.ChangeType:
		if isFunc(v.Type()) {
			// A function under another name: known where it is used.
			if !callsOnly(v) {
				g.errorf("%s", notKnown)
			}
			return
		}
		if _, same := g.sameSlice(v); same {
			return // nothing to do: see loc
		}
		g.assign(v, v.X)
	case *ssa.Field:
		st := v.X.Type().Underlying().(*types.Struct)
		base, off := g.mem(v.X)
		g.load(v, base, off+int16(g.fieldOffset(st, v.Field)))
	case *ssa.Index:
		if isString(v.X.Type()) {
			a := g.sliceAddr(v.X)
			if c, ok := v.Index.(*ssa.Const); ok {
				a.elemN, a.off = g.constVal(c), g.constVal(c)
			} else if a.kind == aMem {
				a.elem = v.Index
			} else {
				a.idx = []index{{v.Index, 1, -1}}
			}
			if a.kind == aMem {
				a.off = 0
			}
			base, off := g.ea(a, 1)
			g.load(v, base, off)
			return
		}
		arr, ok := v.X.Type().Underlying().(*types.Array)
		if !ok {
			g.errorf("%s", why(v.X.Type()))
			return
		}
		es := g.memSize(arr.Elem())
		base, off := g.mem(v.X)
		if c, isConst := v.Index.(*ssa.Const); isConst {
			g.load(v, base, off+int16(g.constVal(c)*es))
			return
		}
		// A run-time index into an array value, as in "for _, v := range a".
		if base != asm.R0 {
			g.emit(asm.Mov.Reg(asm.R0, base))
		}
		g.addIndexes(addr{idx: []index{{v.Index, es, arr.Len()}}}, asm.R0, 0)
		g.load(v, asm.R0, off)
	case *ssa.Extract:
		g.loc(v) // aliases the tuple
	case *ssa.Slice:
		g.slice(v)
	case *ssa.Lookup:
		g.lookup(v)
	case *ssa.MapUpdate:
		g.mapUpdate(v)
	case *ssa.Send:
		g.ringbufOutput(v.Chan, v.X)
	case *ssa.Select:
		g.selectSend(v)
	case *ssa.Call:
		g.call(v)
	case *ssa.Jump:
		to := v.Block().Succs[0]
		g.phiMoves(v.Block(), to, 0)
		g.jump(to)
	case *ssa.If:
		if t := g.tailIfs[v]; t != nil {
			g.tailBranch(v, t)
			return
		}
		for _, r := range g.loops {
			if r.test == v.Block() && !r.str {
				g.loopNext(r)
				return
			}
		}
		g.branch(v)
	case *ssa.Return:
		value := func() {
			switch {
			case g.viaPtr:
				g.returnViaPtr(v)
				g.emit(asm.Mov.Imm(asm.R0, 0))
			case len(v.Results) == 0:
				g.emit(asm.Mov.Imm(asm.R0, 0))
			default:
				g.reg(v.Results[0], asm.R0)
			}
		}
		if l := g.cb; l != nil {
			// In the body of a map loop: the function around it returns
			// once the helper has been told to stop. Its deferred calls
			// run then, after the result has been worked out here; a
			// result that is read again after them would be read too
			// early.
			if len(g.defers) > 0 {
				for _, res := range v.Results {
					if ld, ok := res.(*ssa.UnOp); ok && ld.Block() == v.Block() {
						g.errorf("a return from inside a range over a map is not supported in a function whose deferred calls can change its result")
						break
					}
				}
			}
			value()
			g.emit(asm.StoreMem(asm.R10, l.ret.off, asm.R0, asm.DWord))
			l.usesRet = true
			g.emit(asm.Ja.Label(l.name + ".ret"))
			return
		}
		g.ret(value)
	case *ssa.Panic:
		g.emit(asm.Ja.Label(g.panicLabel()))
	case *ssa.MakeInterface:
		g.makeIface(v)
	case *ssa.Go:
		g.errorf("goroutines are not supported in BPF")
	case *ssa.Defer:
		g.deferCall(v)
	case *ssa.RunDefers:
		g.deferPoint()
	case *ssa.MakeClosure:
		g.closure(v)
	case *ssa.MakeMap, *ssa.MakeChan:
		g.errorf("maps and channels must be package-level variables in BPF")
	case *ssa.MakeSlice:
		g.errorf("make needs a constant length for a slice in BPF, or use a fixed-size array")
	case *ssa.Range:
		if isString(v.X.Type()) {
			g.strRange(v)
		}
	case *ssa.Next:
		if v.IsString {
			g.strNext(v)
			return
		}
		for _, l := range g.each {
			if l.next == v {
				g.eachCall(l)
			}
		}
	case *ssa.TypeAssert:
		g.typeAssert(v)
	case *ssa.ChangeInterface:
		g.changeIface(v)
	default:
		g.errorf("%T is not supported in BPF", ins)
	}
}

// load reads the value v from memory at [base+off].
func (g *fgen) load(v ssa.Value, base asm.Register, off int16) {
	switch g.kindOf(v.Type()) {
	case kScalar:
		d := g.out(v, asm.R1)
		g.emit(asm.LoadMem(d, base, off, asmSize(g.memSize(v.Type()))))
		if _, signed := g.intInfo(v.Type()); signed {
			g.norm(d, v.Type())
		}
		g.set(v, d)
	case kAgg:
		g.copyMem(asm.R10, g.loc(v).off, base, off, g.memSize(v.Type()), g.alignOf(v.Type()))
	case kSlice:
		// From a slice variable that a function literal uses.
		if !g.stackSlice(v) {
			if base == asm.R0 || base == asm.R5 {
				g.emit(asm.Mov.Reg(asm.R1, base))
				base = asm.R1
			}
			g.copyMem(asm.R10, g.loc(v).off, base, off, 8*sliceWords, 8)
		}
	case kNone:
	default:
		g.errorf("%s", why(v.Type()))
	}
}

func (g *fgen) unop(v *ssa.UnOp) {
	switch v.Op {
	case token.MUL:
		if gl, ok := v.X.(*ssa.Global); ok {
			if k := g.kindOf(v.Type()); k == kHandle || k == kNone {
				return // maps, channels and things like binary.BigEndian
			}
			if isError(v.Type()) {
				// An error of the package: a number.
				id, ok := g.c.sentinel(gl)
				if !ok {
					g.errorf("package-level variable %s: an error variable is set to errors.New where it is declared, and nowhere else, in BPF", gl.Name())
				}
				d := g.out(v, asm.R0)
				g.movImm(d, id)
				g.set(v, d)
				return
			}
		}
		if g.elide[v] {
			return
		}
		a := g.addrOf(v.X)
		if a.kernel {
			g.kernelLoad(v, a)
			return
		}
		base, off := g.ea(a, g.memSize(v.Type()))
		g.load(v, base, off)
	case token.SUB, token.XOR, token.NOT:
		d := g.out(v, asm.R0)
		if x := g.use(v.X, asm.R1); x != d {
			g.emit(asm.Mov.Reg(d, x))
		}
		switch v.Op {
		case token.SUB:
			g.emit(asm.Neg.Imm(d, 0))
			g.norm(d, v.Type())
		case token.XOR:
			g.emit(asm.Xor.Imm(d, -1))
			g.norm(d, v.Type())
		case token.NOT:
			g.emit(asm.Xor.Imm(d, 1))
		}
		g.set(v, d)
	case token.ARROW:
		if m := g.mapOf(v.X); m != nil && (m.Type == ebpf.Queue || m.Type == ebpf.Stack) {
			g.errorf("receiving from %s would wait until there is something in it, which a BPF program cannot do; use select with a default case", m.Name)
			return
		}
		g.errorf("receiving from a channel is not supported in BPF; channels only carry events to userland")
	default:
		g.errorf("operator %s is not supported in BPF", v.Op)
	}
}

func (g *fgen) store(s *ssa.Store) {
	t := s.Val.Type()
	if a, ok := s.Addr.(*ssa.Alloc); ok && funcCell(a) {
		return // a function in a variable: see funcVar
	}
	if gl, ok := s.Addr.(*ssa.Global); ok && g.kindOf(t) == kHandle {
		g.errorf("%s: a map or channel variable cannot be reassigned in BPF", gl.Name())
		return
	}
	if g.kindOf(t) == kSlice {
		// A slice variable that a function literal uses lives in the
		// frame of the function it belongs to.
		switch at := s.Addr.(type) {
		case *ssa.Alloc:
			g.copyTo(g.region(at), s.Val)
		case *ssa.FreeVar:
			g.errorf("a function literal can use a slice or string variable of the function around it, but not assign to it, in BPF")
		default:
			g.errorf("%s", why(t))
		}
		return
	}
	a := g.addrOf(s.Addr)
	if a.kernel {
		g.errorf("kernel memory is read-only")
		return
	}
	size := g.memSize(t)
	switch g.kindOf(t) {
	case kScalar:
		if n, ok := g.imm(s.Val); ok {
			base, off := g.ea(a, size)
			g.emit(asm.Instruction{OpCode: asm.StoreImmOp(asmSize(size)), Dst: base, Offset: off, Constant: int64(n)})
			g.plainBytes(a, base, off, size)
			return
		}
		val := g.use(s.Val, asm.R1)
		base, off := g.ea(a, size)
		g.emit(asm.StoreMem(base, off, val, asmSize(size)))
		g.plainBytes(a, base, off, size)
	case kAgg:
		if _, zero := s.Val.(*ssa.Const); zero {
			// *p = T{}: store zeros, instead of copying a zeroed T.
			align := g.alignOf(t)
			if a.kind == aGlobal || a.kind == aPtr && g.mapValue(a.base) {
				align = 8 // only the stack insists on aligned stores
			}
			base, off := g.ea(a, size)
			g.zeroMem(base, off, size, align)
			g.plainBytes(a, base, off, size)
			return
		}
		src, srcOff := g.mem(s.Val)
		if src == asm.R0 {
			g.emit(asm.Mov.Reg(asm.R1, src)) // the destination may need R0 too
			src = asm.R1
		}
		base, off := g.ea(a, size)
		g.copyMem(base, off, src, srcOff, size, g.alignOf(t))
		g.plainBytes(a, base, off, size)
	case kNone:
	default:
		g.errorf("%s", why(t))
	}
}

var aluOps = map[token.Token]asm.ALUOp{
	token.ADD: asm.Add, token.SUB: asm.Sub, token.MUL: asm.Mul,
	token.AND: asm.And, token.OR: asm.Or, token.XOR: asm.Xor,
}

func (g *fgen) binop(v *ssa.BinOp) {
	if g.fused[v] {
		return
	}
	t := v.X.Type()
	if isString(t) && v.Op != token.EQL && v.Op != token.NEQ {
		if v.Op == token.ADD {
			g.errorf("strings cannot be joined in BPF: there is nowhere to put the result")
		} else {
			g.errorf("strings can only be compared with == and != in BPF")
		}
		return
	}
	if k := g.kindOf(t); k != kScalar && !((k == kAgg || k == kSlice || k == kHandle) && isCompare(v.Op)) {
		g.errorf("%s", why(t))
		return
	}
	_, signed := g.intInfo(t)

	if isCompare(v.Op) {
		done := g.e.newLabel(g.name)
		g.compare(v, done, func() { g.emit(asm.Mov.Imm(asm.R3, 1)) }, false)
		g.emit(asm.Mov.Imm(asm.R3, 0))
		g.e.label(done)
		g.set(v, asm.R3)
		return
	}

	// The result is computed in w: v's home register when it has one,
	// unless that register still holds the right operand.
	x := g.use(v.X, asm.R1)
	work := func(y asm.Register) asm.Register {
		w := g.out(v, asm.R0)
		if w == y && w != x {
			w = asm.R0
		}
		if w != x {
			g.emit(asm.Mov.Reg(w, x))
		}
		return w
	}
	var w asm.Register
	yc, yConst := v.Y.(*ssa.Const)

	switch op, simple := aluOps[v.Op]; {
	case simple:
		if n, ok := g.imm(v.Y); ok {
			w = work(asm.R2)
			g.emit(op.Imm(w, n))
		} else {
			y := g.use(v.Y, asm.R2)
			w = work(y)
			g.emit(op.Reg(w, y))
		}
	case v.Op == token.AND_NOT:
		g.reg(v.Y, asm.R2)
		g.emit(asm.Xor.Imm(asm.R2, -1))
		w = work(asm.R2)
		g.emit(asm.And.Reg(w, asm.R2))
	case v.Op == token.QUO || v.Op == token.REM:
		y := g.use(v.Y, asm.R2)
		// Go panics on division by zero; BPF would quietly give 0.
		if !yConst {
			g.emit(asm.JEq.Imm(y, 0, g.panicLabel()))
		}
		op := asm.Div
		if v.Op == token.REM {
			op = asm.Mod
		}
		if !signed {
			w = work(y)
			g.emit(op.Reg(w, y))
			break
		}
		// Signed division. BPF only got signed divide instructions in
		// Linux 6.6, so divide the magnitudes and fix up the sign, which
		// works on every kernel: the quotient is negative when the signs
		// differ, the remainder takes the sign of the dividend.
		g.emit(asm.Mov.Reg(asm.R5, x))
		if v.Op == token.QUO {
			g.emit(asm.Xor.Reg(asm.R5, y))
		}
		g.emit(asm.Mov.Reg(asm.R0, x))
		g.emit(asm.Mov.Reg(asm.R4, y))
		for _, r := range []asm.Register{asm.R0, asm.R4} {
			pos := g.e.newLabel(g.name)
			g.emit(asm.JSGE.Imm(r, 0, pos))
			g.emit(asm.Neg.Imm(r, 0))
			g.e.label(pos)
		}
		g.emit(op.Reg(asm.R0, asm.R4))
		pos := g.e.newLabel(g.name)
		g.emit(asm.JSGE.Imm(asm.R5, 0, pos))
		g.emit(asm.Neg.Imm(asm.R0, 0))
		g.e.label(pos)
		w = g.out(v, asm.R0)
		if w != asm.R0 {
			g.emit(asm.Mov.Reg(w, asm.R0))
		}
	case v.Op == token.SHL || v.Op == token.SHR:
		arith := v.Op == token.SHR && signed
		op := asm.RSh
		switch {
		case v.Op == token.SHL:
			op = asm.LSh
		case arith:
			op = asm.ArSh
		}
		if yConst && uint64(g.constVal(yc)) <= 63 {
			w = work(asm.R2)
			g.emit(op.Imm(w, int32(g.constVal(yc))))
			break
		}
		// Go defines shifts by 64 or more; BPF masks the count.
		g.reg(v.Y, asm.R2)
		w = work(asm.R2)
		ok := g.e.newLabel(g.name)
		g.emit(asm.JLE.Imm(asm.R2, 63, ok))
		if arith {
			g.emit(asm.Mov.Imm(asm.R2, 63))
		} else {
			g.emit(asm.Mov.Imm(w, 0))
			g.emit(asm.Mov.Imm(asm.R2, 0))
		}
		g.e.label(ok)
		g.emit(op.Reg(w, asm.R2))
	default:
		g.errorf("operator %s is not supported in BPF", v.Op)
		return
	}
	g.norm(w, v.Type())
	g.set(v, w)
}

// compare emits "if X op Y { before(); goto target }". before runs just
// ahead of the jump, with the operands already loaded; it may use R3.
func (g *fgen) compare(v *ssa.BinOp, target string, before func(), invert bool) {
	t := v.X.Type()
	_, signed := g.intInfo(t)
	var op asm.JumpOp
	tok := v.Op
	if invert {
		tok = map[token.Token]token.Token{
			token.EQL: token.NEQ, token.NEQ: token.EQL,
			token.LSS: token.GEQ, token.GEQ: token.LSS,
			token.LEQ: token.GTR, token.GTR: token.LEQ,
		}[tok]
	}
	switch tok {
	case token.EQL:
		op = asm.JEq
	case token.NEQ:
		op = asm.JNE
	case token.LSS:
		op = map[bool]asm.JumpOp{false: asm.JLT, true: asm.JSLT}[signed]
	case token.LEQ:
		op = map[bool]asm.JumpOp{false: asm.JLE, true: asm.JSLE}[signed]
	case token.GTR:
		op = map[bool]asm.JumpOp{false: asm.JGT, true: asm.JSGT}[signed]
	case token.GEQ:
		op = map[bool]asm.JumpOp{false: asm.JGE, true: asm.JSGE}[signed]
	}
	if g.kindOf(t) == kAgg && (tok == token.EQL || tok == token.NEQ) {
		g.compareMem(v, tok == token.EQL, target, before)
		return
	}
	if isString(t) && (tok == token.EQL || tok == token.NEQ) {
		g.bytesEqual(v.X, v.Y, eqAll)
		if before != nil {
			before()
		}
		if tok == token.EQL {
			g.emit(asm.JNE.Imm(asm.R0, 0, target))
		} else {
			g.emit(asm.JEq.Imm(asm.R0, 0, target))
		}
		return
	}
	if g.kindOf(t) == kSlice && (tok == token.EQL || tok == token.NEQ) {
		// A slice can only be compared with nil: is its pointer zero?
		s := v.X
		if _, isNil := s.(*ssa.Const); isNil {
			s = v.Y
		}
		if _, isNil := s.(*ssa.Const); isNil {
			g.emit(asm.Mov.Imm(asm.R1, 0))
		} else {
			g.emit(asm.LoadMem(asm.R1, asm.R10, g.loc(s).off, asm.DWord))
		}
		if before != nil {
			before()
		}
		g.emit(op.Imm(asm.R1, 0, target))
		return
	}
	if isString(t) {
		g.errorf("strings can only be compared with == and != in BPF")
		return
	}
	if !word(g.kindOf(t)) {
		g.errorf("%s", why(t))
		return
	}
	x := g.use(v.X, asm.R1)
	if n, ok := g.imm(v.Y); ok {
		// Comparing a pointer with the immediate 0 is how the verifier
		// learns that a map lookup result is not nil.
		if before != nil {
			before()
		}
		g.emit(op.Imm(x, n, target))
		return
	}
	y := g.use(v.Y, asm.R2)
	if before != nil {
		before()
	}
	g.emit(op.Reg(x, y, target))
}

// leaves calls fn for every run of bytes of a value of type t that takes
// part in ==: each scalar field, and each array of bytes as one run. Padding
// and blank fields are left out, as Go's comparison leaves them out.
func (g *fgen) leaves(t types.Type, off int64, fn func(off, n, align int64)) {
	switch u := t.Underlying().(type) {
	case *types.Struct:
		fields := make([]*types.Var, u.NumFields())
		for i := range fields {
			fields[i] = u.Field(i)
		}
		offsets := g.c.sizes.Offsetsof(fields)
		for i, f := range fields {
			if f.Name() != "_" {
				g.leaves(f.Type(), off+offsets[i], fn)
			}
		}
	case *types.Array:
		es := g.memSize(u.Elem())
		if _, basic := u.Elem().Underlying().(*types.Basic); basic && es == 1 {
			fn(off, u.Len(), 1)
			return
		}
		for i := int64(0); i < u.Len(); i++ {
			g.leaves(u.Elem(), off+i*es, fn)
		}
	default:
		fn(off, g.memSize(t), g.alignOf(t))
	}
}

// compareMem compiles == and != on structs and arrays: "if X == Y { goto
// target }" when equal is set, "if X != Y { goto target }" otherwise. The
// values are compared field by field in memory.
func (g *fgen) compareMem(v *ssa.BinOp, equal bool, target string, before func()) {
	xb, xo := g.mem(v.X)
	if xb == asm.R0 {
		g.emit(asm.Mov.Reg(asm.R2, asm.R0)) // the other operand may need R0
		xb = asm.R2
	}
	yb, yo := g.mem(v.Y)
	if before != nil {
		before()
	}
	differ := target
	if equal {
		differ = g.e.newLabel(g.name)
	}
	alignAt := func(base asm.Register, off, i, align int64) int64 {
		if base == asm.R10 {
			return lowbit(off + i)
		}
		return min(align, lowbit(i))
	}
	g.leaves(v.X.Type(), 0, func(off, n, align int64) {
		for i := int64(0); i < n; {
			step := min(alignAt(xb, int64(xo)+off, i, align), alignAt(yb, int64(yo)+off, i, align))
			for step > n-i {
				step /= 2
			}
			g.emit(asm.LoadMem(asm.R1, xb, xo+int16(off+i), asmSize(step)))
			g.emit(asm.LoadMem(asm.R5, yb, yo+int16(off+i), asmSize(step)))
			g.emit(asm.JNE.Reg(asm.R1, asm.R5, differ))
			i += step
		}
	})
	if equal {
		g.emit(asm.Ja.Label(target))
		g.e.label(differ)
	}
}

// jump goes to block to, unless it is laid out next anyway.
func (g *fgen) jump(to *ssa.BasicBlock) {
	if to != g.next {
		g.emit(asm.Ja.Label(g.blockLabel(to)))
	}
}

func (g *fgen) branch(v *ssa.If) {
	b := v.Block()
	then, els := b.Succs[0], b.Succs[1]
	cmp, fused := v.Cond.(*ssa.BinOp)
	fused = fused && g.fused[cmp]
	if fused {
		g.pos = cmp.Pos()
	}

	// When the true branch is laid out next, branch on the opposite
	// condition and fall through.
	if then == g.next && then != els && !hasPhi(then) && !hasPhi(els) {
		if fused {
			g.compare(cmp, g.blockLabel(els), nil, true)
		} else {
			g.emit(asm.JEq.Imm(g.use(v.Cond, asm.R1), 0, g.blockLabel(els)))
		}
		return
	}

	thenLabel := g.blockLabel(then)
	if hasPhi(then) {
		thenLabel = g.e.newLabel(g.name)
	}
	if fused {
		g.compare(cmp, thenLabel, nil, false)
	} else {
		g.emit(asm.JNE.Imm(g.use(v.Cond, asm.R1), 0, thenLabel))
	}
	// Phi assignments happen on the edge, after the decision, so that the
	// path not taken keeps its values.
	which := 0
	if then == els {
		which = 1
	}
	g.phiMoves(b, els, which)
	if hasPhi(then) {
		g.emit(asm.Ja.Label(g.blockLabel(els)))
		g.e.label(thenLabel)
		g.phiMoves(b, then, 0)
		g.jump(then)
	} else {
		g.jump(els)
	}
}

// slice handles x[lo:hi]: memSlice for an array or a slice of one, and the
// rest of this function for packet slices.
func (g *fgen) slice(v *ssa.Slice) {
	if g.kindOf(v.Type()) != kSlice {
		g.errorf("%s", why(v.Type()))
		return
	}
	if v.Max != nil {
		g.errorf("three-index slices are not supported in BPF")
		return
	}
	if !g.sk(v).packet() {
		g.memSlice(v)
		return
	}
	g.pktSlice(v)
}

// ---- maps and channels ----------------------------------------------------

// mapOf resolves a map or channel operand to its package-level variable.
func (g *fgen) mapOf(v ssa.Value) *Map {
	if u, ok := v.(*ssa.UnOp); ok && u.Op == token.MUL {
		if gl, ok := u.X.(*ssa.Global); ok {
			if obj, ok := gl.Object().(*types.Var); ok {
				if m := g.c.maps[obj]; m != nil {
					return m
				}
			}
			if gl.Pkg != g.c.spkg {
				g.errorf("%s.%s: maps and channels are declared in the package of the program, not in a library", gl.Pkg.Pkg.Name(), gl.Name())
				return nil
			}
		}
	}
	if m, ok := g.innerOf(v); ok {
		return m
	}
	g.errorf("maps and channels must be used directly through their package-level variable in BPF")
	return nil
}

func (g *fgen) mapPtr(m *Map, r asm.Register) {
	g.emit(asm.LoadMapPtr(r, 0).WithReference(m.Name))
}

// lookup compiles v := m[k] and v, ok := m[k].
func (g *fgen) lookup(v *ssa.Lookup) {
	if _, ok := v.X.Type().Underlying().(*types.Map); !ok {
		g.errorf("strings are not supported in BPF; use a fixed-size byte array")
		return
	}
	m := g.mapOf(v.X)
	if m == nil {
		return
	}
	switch {
	case m.Type == ebpf.BloomFilter:
		g.bloomHas(m, v)
		return
	case m.Type == ebpf.SockHash || m.Type == ebpf.SockMap:
		g.errorf("map %s: a socket cannot be taken out of the map as a value; hand it to bpf.MsgRedirect or bpf.SkAssign by its key", m.Name)
		return
	case m.Object != "":
		g.storageGet(m, v.Index, nil)
	default:
		// Reading a nil map finds nothing, as in Go.
		absent := g.e.newLabel(g.name)
		g.ptrTo(v.Index, asm.R2)
		g.emit(asm.Mov.Imm(asm.R0, 0))
		g.mapArg(m, v.X, asm.R1, absent)
		g.emit(asm.FnMapLookupElem.Call())
		g.e.label(absent)
	}

	if m.ValuePtr || m.Inner != nil {
		// map[K]*V: the lookup result is the pointer, nil when missing.
		if !v.CommaOk {
			g.set(v, asm.R0)
			return
		}
		dst := g.loc(v)
		found := g.e.newLabel(g.name)
		g.emit(asm.StoreMem(asm.R10, dst.off, asm.R0, asm.DWord))
		g.emit(asm.Mov.Imm(asm.R1, 1))
		g.emit(asm.JNE.Imm(asm.R0, 0, found))
		g.emit(asm.Mov.Imm(asm.R1, 0))
		g.e.label(found)
		g.emit(asm.StoreMem(asm.R10, dst.off+8, asm.R1, asm.DWord))
		return
	}

	// map[K]V: copy the value out, or the zero value when missing.
	if !v.CommaOk && g.kindOf(m.Value) == kScalar {
		d := g.out(v, asm.R1)
		done := g.e.newLabel(g.name)
		g.emit(asm.Mov.Imm(d, 0))
		g.emit(asm.JEq.Imm(asm.R0, 0, done))
		g.emit(asm.LoadMem(d, asm.R0, 0, asmSize(g.memSize(m.Value))))
		if _, signed := g.intInfo(m.Value); signed {
			g.norm(d, m.Value)
		}
		g.e.label(done)
		g.set(v, d)
		return
	}
	dst := g.loc(v)
	valSlot := g.slotSize(m.Value)
	missing, done := g.e.newLabel(g.name), g.e.newLabel(g.name)
	g.emit(asm.JEq.Imm(asm.R0, 0, missing))
	switch g.kindOf(m.Value) {
	case kScalar:
		g.emit(asm.LoadMem(asm.R1, asm.R0, 0, asmSize(g.memSize(m.Value))))
		if _, signed := g.intInfo(m.Value); signed {
			g.norm(asm.R1, m.Value)
		}
		g.emit(asm.StoreMem(asm.R10, dst.off, asm.R1, asm.DWord))
	default:
		g.copyMem(asm.R10, dst.off, asm.R0, 0, g.memSize(m.Value), 8)
	}
	if v.CommaOk {
		g.emit(storeImm(dst.off+int16(valSlot), 1))
	}
	g.emit(asm.Ja.Label(done))
	g.e.label(missing)
	g.zero(loc{off: dst.off, size: valSlot})
	if v.CommaOk {
		g.emit(storeImm(dst.off+int16(valSlot), 0))
	}
	g.e.label(done)
}

// mapUpdate compiles m[k] = v.
func (g *fgen) mapUpdate(v *ssa.MapUpdate) {
	m := g.mapOf(v.Map)
	if m == nil {
		return
	}
	switch {
	case m.Object != "":
		g.storageGet(m, v.Key, v.Value)
		return
	case m.Type == ebpf.BloomFilter:
		g.push(m, v.Key)
		return
	case m.Type == ebpf.SockHash || m.Type == ebpf.SockMap:
		g.sockPut(m, v)
		return
	case m.Inner != nil:
		g.errorf("map %s: the maps in a map of maps are put there from userland", m.Name)
		return
	}
	g.ptrTo(v.Key, asm.R2)
	if m.ValuePtr {
		g.reg(v.Value, asm.R3) // already a pointer to the struct
	} else {
		g.ptrTo(v.Value, asm.R3)
	}
	absent := ""
	if m.outer != nil {
		absent = g.panicLabel() // assignment to an entry of a nil map
	}
	g.mapArg(m, v.Map, asm.R1, absent)
	g.emit(asm.Mov.Imm(asm.R4, 0)) // BPF_ANY
	g.emit(asm.FnMapUpdateElem.Call())
}

// ringbufOutput compiles ch <- x to bpf_ringbuf_output(ch, &x, sizeof x, 0).
// A full ring buffer drops the event.
func (g *fgen) ringbufOutput(ch, x ssa.Value) bool {
	m := g.mapOf(ch)
	if m == nil {
		return false
	}
	if m.Type == ebpf.Queue || m.Type == ebpf.Stack {
		g.push(m, x)
		return true
	}
	g.ptrTo(x, asm.R2)
	g.mapPtr(m, asm.R1)
	g.emit(asm.Mov.Imm(asm.R3, int32(m.ValueSize)))
	g.emit(asm.Mov.Imm(asm.R4, 0))
	g.emit(asm.FnRingbufOutput.Call())
	return true
}

// selectSend compiles the non-blocking send
//
//	select {
//	case ch <- x:
//	default:
//	}
//
// whose default branch runs when the ring buffer is full.
func (g *fgen) selectSend(v *ssa.Select) {
	if !v.Blocking && len(v.States) == 1 && v.States[0].Dir == types.RecvOnly {
		g.selectRecv(v)
		return
	}
	if v.Blocking || len(v.States) != 1 || v.States[0].Dir != types.SendOnly {
		g.errorf("only a select with one case and a default is supported in BPF")
		return
	}
	if !g.ringbufOutput(v.States[0].Chan, v.States[0].Send) {
		return
	}
	// The result tuple is (index int, recvOk bool): 0 when sent, -1 for
	// default.
	dst := g.loc(v)
	sent := g.e.newLabel(g.name)
	g.emit(asm.JEq.Imm(asm.R0, 0, sent))
	g.emit(asm.Mov.Imm(asm.R0, -1))
	g.e.label(sent)
	g.emit(asm.StoreMem(asm.R10, dst.off, asm.R0, asm.DWord))
	g.emit(storeImm(dst.off+8, 0))
}
