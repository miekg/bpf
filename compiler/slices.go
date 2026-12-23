package compiler

import (
	"go/constant"
	"go/token"
	"go/types"

	"github.com/cilium/ebpf/asm"
	"golang.org/x/tools/go/ssa"
)

// Slices come in two kinds, which the verifier wants checked differently.
//
// A packet slice is a pointer into the packet, the packet's end, and a
// length. An access is safe when it ends before data_end, and that
// comparison of two pointers is the only proof the verifier accepts for
// packet memory. The length is there for Go: pkt[2:6] has four bytes,
// however much packet follows. A packet slice that runs to the end of the
// packet (ctx.Packet(), pkt[n:]) is called a tail; for those the check
// against data_end is the check against the length, and one is enough.
//
// A memory slice is cut from an array: one on the stack, in a map value or
// in a package-level variable. There the verifier wants an offset that is
// provably inside the array, so the slice is kept as the array's address
// and a range of elements, [lo, hi): s[i] is element lo+i of the array,
// checked against hi, which the verifier knows to be at most the length of
// the array. (A pointer to element lo with a length would be shorter, but
// the verifier cannot tell that "pointer + i" stays inside the array when
// lo is not a constant.)
//
// Both kinds have the same Go type, so which one a value is has to be
// worked out from where it comes from. That is done per function, and a
// function with slice parameters is compiled once for each combination of
// kinds it is called with.
type skind uint8

const (
	sNil skind = iota // nil, or not known: compiled as an empty memory slice
	sPkt              // a tail of the packet
	sCut              // a part of the packet with its own length
	sMem
)

func (k skind) packet() bool { return k == sPkt || k == sCut }

// A slice occupies three words in the frame and in a call.
//
//	packet:  pointer, data_end, length
//	memory:  address of the array, lo, hi
const sliceWords = 3

// sliceInfo is what is known about the slices of one function, for one
// combination of parameter kinds.
type sliceInfo struct {
	kinds   map[ssa.Value]skind
	results []skind // per result of the function

	// The verifier does not let a function hand a pointer into the stack
	// back to its caller, in a register or through memory. A function
	// that returns a slice of the array one of its parameters is a slice
	// of ("return s[n:]") therefore returns only the range; the caller
	// knows the array. roots says which parameter's array each slice is
	// in, and alias the same for each result.
	roots map[ssa.Value]int
	alias []int
}

// Where the array of a memory slice comes from, besides the number of a
// parameter.
const (
	rootUnknown = -1 - iota // not worked out yet, or nil
	rootOwn                 // a package-level variable, a map value, the packet
	rootLocal               // an array on this function's stack
	rootMixed               // different ones on different paths
)

func joinRoot(a, b int) int {
	switch {
	case a == rootUnknown:
		return b
	case b == rootUnknown || a == b:
		return a
	}
	return rootMixed
}

// local reports whether the address p is in the stack frame of the function
// it is in.
func local(p ssa.Value) bool {
	switch p := p.(type) {
	case *ssa.Alloc, *ssa.FreeVar:
		// A variable of the function around a function literal is on
		// that function's stack.
		return true
	case *ssa.FieldAddr:
		return local(p.X)
	case *ssa.IndexAddr:
		return !isSlice(p.X.Type()) && local(p.X)
	}
	return false
}

type sliceKey struct {
	fn *ssa.Function
	pk string
}

// isSlice reports whether t is a slice or a string: a string is compiled as
// a slice of bytes that cannot be written to.
func isSlice(t types.Type) bool {
	switch u := t.Underlying().(type) {
	case *types.Slice:
		return true
	case *types.Basic:
		return u.Info()&types.IsString != 0
	}
	return false
}

// sliceCell reports whether v is the address of a slice or string variable
// that is kept in the frame: one that a function literal uses.
func sliceCell(v ssa.Value) bool {
	switch v.(type) {
	case *ssa.Alloc, *ssa.FreeVar:
		p, ok := v.Type().Underlying().(*types.Pointer)
		return ok && isSlice(p.Elem())
	}
	return false
}

func isString(t types.Type) bool {
	u, ok := t.Underlying().(*types.Basic)
	return ok && u.Info()&types.IsString != 0
}

// elemOf is the type of the elements of the slice or string type t.
func elemOf(t types.Type) types.Type {
	if s, ok := t.Underlying().(*types.Slice); ok {
		return s.Elem()
	}
	return types.Typ[types.Byte]
}

// nilSlice reports whether v is the constant nil slice or the empty string,
// which need no memory.
func nilSlice(v ssa.Value) bool {
	c, ok := v.(*ssa.Const)
	return ok && (c.Value == nil || c.Value.Kind() != constant.String || constant.StringVal(c.Value) == "")
}

// strConst returns the bytes of v if it is a string constant that is not
// empty.
func strConst(v ssa.Value) (string, bool) {
	c, ok := v.(*ssa.Const)
	if !ok || c.Value == nil || c.Value.Kind() != constant.String || !isString(c.Type()) {
		return "", false
	}
	s := constant.StringVal(c.Value)
	return s, s != ""
}

// variant describes the kinds of the slice arguments of a call as a string,
// one letter per slice parameter.
func variant(kinds []skind) string {
	b := make([]byte, len(kinds))
	for i, k := range kinds {
		b[i] = map[skind]byte{sNil: 'm', sMem: 'm', sPkt: 'p', sCut: 'c'}[k]
	}
	return string(b)
}

// variantName is the label of fn compiled for the parameter kinds pk. The
// all-packet variant keeps the plain name.
func variantName(fn *ssa.Function, pk string) string {
	letters, fns := splitPK(pk)
	if fns != "" {
		return funcName(fn) + "$" + pk
	}
	for i := range letters {
		if letters[i] != 'p' {
			return funcName(fn) + "$" + pk
		}
	}
	return funcName(fn)
}

// join is the kind of a value that is a in one place and b in another: a
// tail of the packet can stand in for a part of it, nil for anything.
func join(a, b skind) (skind, bool) {
	switch {
	case a == sNil:
		return b, true
	case b == sNil || a == b:
		return a, true
	case a.packet() && b.packet():
		return sCut, true
	}
	return a, false
}

// slices works out the kind of every slice in fn, given the kinds pk of its
// slice parameters.
func (c *compiler) slices(fn *ssa.Function, pk string) *sliceInfo {
	key := sliceKey{fn, pk}
	if si, ok := c.sliceMemo[key]; ok {
		return si
	}
	nres := fn.Signature.Results().Len()
	si := &sliceInfo{kinds: map[ssa.Value]skind{}, results: make([]skind, nres), roots: map[ssa.Value]int{}, alias: make([]int, nres)}
	for i := range si.alias {
		si.alias[i] = rootUnknown
	}
	c.sliceMemo[key] = si // a recursive call sees what is known so far
	whole := pk
	pk, _ = splitPK(pk) // the letters

	var vals []ssa.Value
	n := 0
	for i, p := range fn.Params {
		if isSlice(p.Type()) {
			si.roots[p] = i
			k := sMem
			if n < len(pk) {
				k = map[byte]skind{'m': sMem, 'p': sPkt, 'c': sCut}[pk[n]]
			}
			si.kinds[p] = k
			n++
		}
	}
	// A slice variable that a function literal uses is not a value but a
	// place in the frame (see closures.go). The literal gets its address,
	// and the kind of what is in it comes with the kinds of the
	// parameters. What it is a slice of is not known here, and may be an
	// array on the stack of the function the variable belongs to.
	for _, fv := range append(c.ownVars(fn, whole), c.hidden(fn, whole)...) {
		if sliceCell(fv) {
			k := sMem
			if n < len(pk) {
				k = map[byte]skind{'m': sMem, 'p': sPkt, 'c': sCut}[pk[n]]
			}
			si.kinds[fv], si.roots[fv] = k, rootLocal
			n++
		}
	}
	var rets []*ssa.Return
	for _, b := range fn.Blocks {
		for _, ins := range b.Instrs {
			if v, ok := ins.(ssa.Value); ok && (isSlice(v.Type()) || sliceCell(v)) {
				vals = append(vals, v)
			}
			if r, ok := ins.(*ssa.Return); ok {
				rets = append(rets, r)
			}
		}
	}
	kindOf := func(v ssa.Value) skind {
		if _, ok := strConst(v); ok {
			return sMem // in the data map
		}
		return si.kinds[v] // other constants are nil
	}
	rootOf := func(v ssa.Value) int {
		if _, ok := strConst(v); ok {
			return rootOwn
		}
		if r, ok := si.roots[v]; ok {
			return r
		}
		return rootUnknown
	}
	callResult := func(call ssa.Value, i int) (skind, int) {
		cv, ok := call.(*ssa.Call)
		if !ok {
			return sNil, rootUnknown
		}
		callee, _ := c.calleeOf(fn, whole, cv.Common())
		if callee == nil {
			return sNil, rootUnknown
		}
		if isPacketCall(callee) {
			return sPkt, rootOwn
		}
		if partOfArg[callee.RelString(nil)] {
			// A part of its first argument.
			a := cv.Common().Args[0]
			if k := kindOf(a); k.packet() {
				return sCut, rootOf(a)
			} else {
				return k, rootOf(a)
			}
		}
		if !c.ours(callee) {
			return sNil, rootUnknown
		}
		var args []skind
		all, fns, _ := c.callArgs(fn, whole, cv.Common())
		for _, a := range all {
			if isSlice(a.Type()) || sliceCell(a) {
				args = append(args, kindOf(a))
			}
		}
		res := c.slices(callee, variant(args)+fns)
		if i >= len(res.results) {
			return sNil, rootUnknown
		}
		root := res.alias[i]
		if root >= 0 {
			// The array of the callee's parameter is that of our argument.
			root = rootOf(cv.Common().Args[root])
		}
		return res.results[i], root
	}
	eval := func(v ssa.Value) (skind, int) {
		switch v := v.(type) {
		case *ssa.Slice:
			if !isSlice(v.X.Type()) {
				if local(v.X) {
					return sMem, rootLocal
				}
				return sMem, rootOwn // cut from an array
			}
			if k := kindOf(v.X); k == sPkt && v.High != nil {
				return sCut, rootOf(v.X)
			} else {
				return k, rootOf(v.X)
			}
		case *ssa.Phi:
			k, root := sNil, rootUnknown
			for _, e := range v.Edges {
				k, _ = join(k, kindOf(e))
				root = joinRoot(root, rootOf(e))
			}
			return k, root
		case *ssa.ChangeType:
			return kindOf(v.X), rootOf(v.X)
		case *ssa.Alloc:
			// A slice variable in the frame: everything stored in it.
			k, root := sNil, rootUnknown
			for _, ref := range *v.Referrers() {
				if st, ok := ref.(*ssa.Store); ok && st.Addr == ssa.Value(v) {
					k, _ = join(k, kindOf(st.Val))
					root = joinRoot(root, rootOf(st.Val))
				}
			}
			return k, root
		case *ssa.UnOp:
			if sliceCell(v.X) {
				return kindOf(v.X), rootOf(v.X)
			}
		case *ssa.Convert:
			// string(b) is b itself.
			if isSlice(v.X.Type()) {
				return kindOf(v.X), rootOf(v.X)
			}
		case *ssa.Call:
			return callResult(v, 0)
		case *ssa.Extract:
			return callResult(v.Tuple, v.Index)
		}
		return sNil, rootUnknown
	}
	// The kinds depend on each other through loops, and on the callees,
	// whose results depend on the kinds here: repeat until nothing moves.
	for range 16 {
		changed := false
		for _, v := range vals {
			if k, root := eval(v); k != si.kinds[v] || root != rootOf(v) {
				si.kinds[v], si.roots[v] = k, root
				changed = true
			}
		}
		for _, r := range rets {
			for i, res := range r.Results {
				if isSlice(res.Type()) {
					k, _ := join(si.results[i], kindOf(res))
					root := joinRoot(si.alias[i], rootOf(res))
					if k != si.results[i] || root != si.alias[i] {
						si.results[i], si.alias[i] = k, root
						changed = true
					}
				}
			}
		}
		if !changed {
			break
		}
	}

	// A value cannot be both.
	const mixed = "a slice that is sometimes the packet and sometimes not is not supported in BPF"
	for _, v := range vals {
		if p, ok := v.(*ssa.Phi); ok {
			k := sNil
			for _, e := range p.Edges {
				var same bool
				if k, same = join(k, kindOf(e)); !same {
					c.errorf(c.posOf(fn, p.Pos()), mixed)
					break
				}
			}
		}
		if a, ok := v.(*ssa.Alloc); ok {
			k := sNil
			for _, ref := range *a.Referrers() {
				if st, ok := ref.(*ssa.Store); ok && st.Addr == ssa.Value(a) {
					var same bool
					if k, same = join(k, kindOf(st.Val)); !same {
						c.errorf(c.posOf(fn, st.Pos()), mixed)
						break
					}
				}
			}
		}
	}
	for _, r := range rets {
		for i, res := range r.Results {
			if !isSlice(res.Type()) {
				continue
			}
			if _, same := join(kindOf(res), si.results[i]); !same {
				c.errorf(c.posOf(fn, r.Pos()), mixed)
			}
			if si.results[i] == sMem {
				switch si.alias[i] {
				case rootLocal:
					c.errorf(c.posOf(fn, r.Pos()), "%s returns a slice of an array on its own stack, which is gone when it returns", funcName(fn))
				case rootMixed:
					c.errorf(c.posOf(fn, r.Pos()), "%s returns slices of different arrays, which is not supported in BPF", funcName(fn))
				}
			}
		}
	}
	return si
}

func (c *compiler) posOf(fn *ssa.Function, pos token.Pos) token.Pos {
	if pos.IsValid() {
		return pos
	}
	return fn.Pos()
}

// sk returns the kind of the slice v in the function being compiled.
func (g *fgen) sk(v ssa.Value) skind {
	if _, ok := strConst(v); ok {
		return sMem
	}
	return g.si.kinds[v]
}

// calleeVariant returns the variant of a callee that a call with these
// arguments needs.
func (g *fgen) calleeVariant(com *ssa.CallCommon) string {
	var kinds []skind
	args, fns, _ := g.c.callArgs(g.f, g.pk, com)
	for _, a := range args {
		if isSlice(a.Type()) || sliceCell(a) {
			kinds = append(kinds, g.sk(a))
		}
	}
	return variant(kinds) + fns
}

// zeroLo reports whether the memory slice v is known to start at element 0
// of its array, as arr[:] and arr[:n] do. Indexing such a slice needs one
// check instead of two.
func (g *fgen) zeroLo(v ssa.Value) bool {
	switch v := v.(type) {
	case *ssa.Slice:
		if v.Low != nil {
			if n, ok := g.imm(v.Low); !ok || n != 0 {
				return false
			}
		}
		return !isSlice(v.X.Type()) || g.zeroLo(v.X)
	case *ssa.ChangeType:
		return g.zeroLo(v.X)
	case *ssa.Convert:
		return isSlice(v.X.Type()) && g.zeroLo(v.X)
	case *ssa.Const:
		return true
	}
	return false
}

// third loads the third word of the slice at l, its length or the end of its
// range, into r.
//
// The verifier remembers that a register and the stack slot it was loaded
// from hold the same number, so whatever a comparison then says about the
// register it also knows about the slot, and about every copy of the slice,
// in the callers too. After a loop over a slice it would know the length
// exactly, a different one for each number of rounds, and check the rest of
// the program once for each. The shift by nothing makes the register a
// number of its own, with the same bounds.
func (g *fgen) third(r asm.Register, l loc) {
	g.emit(asm.LoadMem(r, asm.R10, l.off+16, asm.DWord))
	g.emit(asm.LSh.Imm(r, 0))
}

// memSlice compiles arr[lo:hi] and s[lo:hi] for memory slices.
func (g *fgen) memSlice(v *ssa.Slice) {
	dst := g.loc(v)
	if nilSlice(v.X) {
		g.zero(dst)
		return
	}
	if g.stackSlice(v) {
		return
	}
	unsignedGT := func(x ssa.Value, limit asm.Register) {
		// x > limit, with a negative x counting as huge.
		if n, ok := g.imm(x); ok {
			g.emit(asm.JLT.Imm(limit, n, g.panicLabel()))
			return
		}
		g.emit(asm.JGT.Reg(g.use(x, asm.R1), limit, g.panicLabel()))
	}
	add := func(r asm.Register, x ssa.Value) {
		if n, ok := g.imm(x); ok {
			g.emit(asm.Add.Imm(r, n))
			return
		}
		g.emit(asm.Add.Reg(r, g.use(x, asm.R1)))
	}

	if ptr, ok := v.X.Type().Underlying().(*types.Pointer); ok {
		arr, ok := ptr.Elem().Underlying().(*types.Array)
		if !ok {
			g.errorf("%s", why(v.X.Type()))
			return
		}
		// The address first: computing it may use the scratch registers.
		base := g.use(v.X, asm.R1)
		g.emit(asm.StoreMem(asm.R10, dst.off, base, asm.DWord))
		g.emit(asm.Mov.Imm(asm.R2, 0))                // lo
		g.emit(asm.Mov.Imm(asm.R3, int32(arr.Len()))) // hi
		if v.High != nil {
			if n, ok := g.imm(v.High); ok {
				if n < 0 || int64(n) > arr.Len() {
					g.errorf("slice bound %d out of range [0:%d]", n, arr.Len())
				}
			}
			g.reg(v.High, asm.R3)
			if _, ok := g.imm(v.High); !ok {
				// This is also where the verifier learns that hi is
				// inside the array.
				g.emit(asm.JGT.Imm(asm.R3, int32(arr.Len()), g.panicLabel()))
			}
		}
		if v.Low != nil {
			unsignedGT(v.Low, asm.R3)
			add(asm.R2, v.Low)
		}
		g.emit(asm.StoreMem(asm.R10, dst.off+8, asm.R2, asm.DWord))
		g.emit(asm.StoreMem(asm.R10, dst.off+16, asm.R3, asm.DWord))
		return
	}

	// A slice of a slice: the same array, a narrower range.
	src := g.loc(v.X)
	g.emit(asm.LoadMem(asm.R2, asm.R10, src.off+8, asm.DWord)) // lo
	g.third(asm.R3, src)                                       // hi
	if v.High != nil {
		g.emit(asm.Mov.Reg(asm.R0, asm.R3))
		g.emit(asm.Sub.Reg(asm.R0, asm.R2)) // len
		unsignedGT(v.High, asm.R0)
		g.emit(asm.Mov.Reg(asm.R0, asm.R2))
		add(asm.R0, v.High)
		// Never taken, but it is how the verifier learns that the new
		// hi is no larger than the old one.
		g.emit(asm.JGT.Reg(asm.R0, asm.R3, g.panicLabel()))
		g.emit(asm.Mov.Reg(asm.R3, asm.R0))
	}
	if v.Low != nil {
		g.emit(asm.Mov.Reg(asm.R0, asm.R3))
		g.emit(asm.Sub.Reg(asm.R0, asm.R2))
		unsignedGT(v.Low, asm.R0)
		add(asm.R2, v.Low)
	}
	g.emit(asm.LoadMem(asm.R1, asm.R10, src.off, asm.DWord))
	g.emit(asm.StoreMem(asm.R10, dst.off, asm.R1, asm.DWord))
	g.emit(asm.StoreMem(asm.R10, dst.off+8, asm.R2, asm.DWord))
	g.emit(asm.StoreMem(asm.R10, dst.off+16, asm.R3, asm.DWord))
}

// memElem leaves in R0 the address of an element of the memory slice at l,
// after Go's bounds check. The element is number index if dyn is false, and
// the value in register i otherwise (i may be R4). extra is the number of
// elements after it that are accessed as well. It clobbers R4 and R5.
func (g *fgen) memElem(l loc, zeroLo bool, dyn bool, i asm.Register, index, extra, es int64) {
	scale := func() {
		if es != 1 {
			g.emit(asm.Mul.Imm(asm.R4, int32(es)))
		}
		g.emit(asm.LoadMem(asm.R0, asm.R10, l.off, asm.DWord))
		g.emit(asm.Add.Reg(asm.R0, asm.R4))
	}
	if zeroLo {
		// lo is 0: the index into the slice is the index into the array.
		g.third(asm.R5, l)
		if extra > 0 {
			g.emit(asm.JLE.Imm(asm.R5, int32(extra), g.panicLabel()))
			g.emit(asm.Sub.Imm(asm.R5, int32(extra)))
		}
		if dyn {
			g.emit(asm.JGE.Reg(i, asm.R5, g.panicLabel()))
			if i != asm.R4 {
				g.emit(asm.Mov.Reg(asm.R4, i))
			}
		} else {
			g.emit(asm.JLE.Imm(asm.R5, int32(index), g.panicLabel()))
			g.emit(asm.Mov.Imm(asm.R4, int32(index)))
		}
		scale()
		return
	}
	// Go's check, against the length...
	g.emit(asm.LoadMem(asm.R5, asm.R10, l.off+8, asm.DWord)) // lo
	g.third(asm.R0, l)                                       // hi
	g.emit(asm.Sub.Reg(asm.R0, asm.R5))                      // len
	if extra > 0 {
		g.emit(asm.JLE.Imm(asm.R0, int32(extra), g.panicLabel()))
		g.emit(asm.Sub.Imm(asm.R0, int32(extra)))
	}
	if dyn {
		g.emit(asm.JGE.Reg(i, asm.R0, g.panicLabel()))
		if i != asm.R4 {
			g.emit(asm.Mov.Reg(asm.R4, i))
		}
	} else {
		g.emit(asm.JLE.Imm(asm.R0, int32(index), g.panicLabel()))
		g.emit(asm.Mov.Imm(asm.R4, int32(index)))
	}
	// ...and the verifier's, of the place in the array against hi. It is
	// never taken, but only this one tells the verifier that the element
	// is inside the array. The last of the elements is what is compared:
	// hi less a few is a number that could be below zero, as far as the
	// verifier knows, and it learns nothing from comparing with that.
	g.emit(asm.Add.Reg(asm.R4, asm.R5))
	g.third(asm.R5, l)
	if extra > 0 {
		g.emit(asm.Add.Imm(asm.R4, int32(extra)))
	}
	g.emit(asm.JGE.Reg(asm.R4, asm.R5, g.panicLabel()))
	if extra > 0 {
		g.emit(asm.Sub.Imm(asm.R4, int32(extra)))
	}
	scale()
}

// sliceAddr is the address of the first element of the slice s.
func (g *fgen) sliceAddr(s ssa.Value) addr {
	if g.sk(s).packet() {
		return addr{kind: aPkt, base: s}
	}
	return addr{kind: aMem, base: s, es: g.memSize(elemOf(s.Type()))}
}

// lenInto computes len(x) into R0. It may clobber R1.
func (g *fgen) lenInto(x ssa.Value) {
	if nilSlice(x) {
		g.emit(asm.Mov.Imm(asm.R0, 0))
		return
	}
	l := g.loc(x)
	if g.sk(x).packet() {
		g.third(asm.R0, l)
		return
	}
	g.third(asm.R0, l)
	g.emit(asm.LoadMem(asm.R1, asm.R10, l.off+8, asm.DWord))
	g.emit(asm.Sub.Reg(asm.R0, asm.R1))
}

// The verifier only follows a pointer into the packet while everything it
// may have moved by, with what is read through it, adds up to less than 64k,
// which is as long as a packet gets. It adds up what the pointer may have
// moved by, not what it has. So the compiler hands the 64k out: a slice of
// the packet that starts at a place known when compiling can be indexed up
// to the end of them, in any other the start can be up to pktStart and an
// index up to pktIndex, and the rest is for what is known when compiling.
const (
	pktStart = 0x3fff
	pktIndex = 0x7fff
)

// pktReach gives the largest offset the verifier follows in the packet
// slice s.
func (g *fgen) pktReach(s ssa.Value) int64 {
	at := int64(0)
	for {
		switch v := s.(type) {
		case *ssa.Slice:
			n := int64(0)
			if v.Low != nil {
				c, ok := v.Low.(*ssa.Const)
				if !ok || c.Value == nil {
					return pktIndex
				}
				n = c.Int64()
			}
			if n < 0 || at+n > 0x7fff {
				return pktIndex
			}
			at, s = at+n, v.X
			continue
		case *ssa.Call:
			if fn := v.Common().StaticCallee(); fn != nil && !g.c.ours(fn) && v.Common().IsInvoke() == false && v.Common().Signature().Recv() != nil && fn.Name() == "Packet" {
				return 0xffff - at
			}
		}
		return pktIndex
	}
}

// elemPtr leaves in R0 the address of element R4 of the slice s, checked.
// It clobbers R4 and R5.
func (g *fgen) elemPtr(s ssa.Value, es int64) {
	l := g.loc(s)
	if g.sk(s).packet() {
		if g.sk(s) == sCut {
			// Packet slices are of bytes: the index is the offset.
			g.third(asm.R5, l)
			g.emit(asm.JGE.Reg(asm.R4, asm.R5, g.panicLabel()))
		} else {
			g.emit(asm.JGT.Imm(asm.R4, int32(g.pktReach(s)-es), g.panicLabel()))
		}
		g.emit(asm.LoadMem(asm.R0, asm.R10, l.off, asm.DWord))
		g.emit(asm.Add.Reg(asm.R0, asm.R4))
		g.emit(asm.Mov.Reg(asm.R4, asm.R0))
		g.emit(asm.Add.Imm(asm.R4, int32(es)))
		g.emit(asm.LoadMem(asm.R5, asm.R10, l.off+8, asm.DWord))
		g.emit(asm.JGT.Reg(asm.R4, asm.R5, g.panicLabel()))
		return
	}
	g.memElem(l, g.zeroLo(s), true, asm.R4, 0, 0, es)
}

// copySlices compiles n := copy(dst, src) as a loop over the elements. The
// verifier follows every round, so the shorter of the two needs a length it
// can bound.
func (g *fgen) copySlices(v *ssa.Call, dst, src ssa.Value) {
	elem := elemOf(dst.Type())
	es := g.memSize(elem)
	if !isSlice(src.Type()) || g.kindOf(elem) != kScalar {
		g.errorf("copy is supported between slices of integers in BPF")
		return
	}
	if nilSlice(dst) || nilSlice(src) {
		g.emit(asm.Mov.Imm(asm.R0, 0))
		g.set(v, asm.R0)
		return
	}
	n, i, back := g.temp(8), g.temp(8), g.temp(8)
	g.lenInto(src)
	g.emit(asm.Mov.Reg(asm.R2, asm.R0))
	g.lenInto(dst)
	shorter := g.e.newLabel(g.name)
	g.emit(asm.JLE.Reg(asm.R0, asm.R2, shorter))
	g.emit(asm.Mov.Reg(asm.R0, asm.R2))
	g.e.label(shorter)
	g.emit(asm.StoreMem(asm.R10, n.off, asm.R0, asm.DWord))
	g.emit(storeImm(i.off, 0))

	// As in Go, the slices may overlap. When the destination starts after
	// the source in the same memory, copy from the last element down.
	g.emit(storeImm(back.off, 0))
	if dk, sk := g.sk(dst), g.sk(src); dk.packet() == sk.packet() {
		d, s := g.loc(dst), g.loc(src)
		forward := g.e.newLabel(g.name)
		g.emit(asm.LoadMem(asm.R1, asm.R10, d.off, asm.DWord))
		g.emit(asm.LoadMem(asm.R2, asm.R10, s.off, asm.DWord))
		if dk.packet() {
			g.emit(asm.JLE.Reg(asm.R1, asm.R2, forward))
		} else {
			g.emit(asm.JNE.Reg(asm.R1, asm.R2, forward)) // different arrays
			g.emit(asm.LoadMem(asm.R1, asm.R10, d.off+8, asm.DWord))
			g.emit(asm.LoadMem(asm.R2, asm.R10, s.off+8, asm.DWord))
			g.emit(asm.JLE.Reg(asm.R1, asm.R2, forward))
		}
		g.emit(storeImm(back.off, 1))
		g.e.label(forward)
	}

	// index puts the number of the element to copy in this round in R4.
	index := func() {
		g.emit(asm.LoadMem(asm.R4, asm.R10, i.off, asm.DWord))
		up := g.e.newLabel(g.name)
		g.emit(asm.LoadMem(asm.R5, asm.R10, back.off, asm.DWord))
		g.emit(asm.JEq.Imm(asm.R5, 0, up))
		g.emit(asm.LoadMem(asm.R5, asm.R10, n.off, asm.DWord))
		g.emit(asm.Sub.Reg(asm.R5, asm.R4))
		g.emit(asm.Mov.Reg(asm.R4, asm.R5))
		g.emit(asm.Sub.Imm(asm.R4, 1))
		g.e.label(up)
	}
	loop, done := g.e.newLabel(g.name), g.e.newLabel(g.name)
	g.e.label(loop)
	g.emit(asm.LoadMem(asm.R4, asm.R10, i.off, asm.DWord))
	g.emit(asm.LoadMem(asm.R1, asm.R10, n.off, asm.DWord))
	g.emit(asm.JGE.Reg(asm.R4, asm.R1, done))
	index()
	g.elemPtr(src, es)
	g.emit(asm.LoadMem(asm.R1, asm.R0, 0, asmSize(es)))
	index()
	g.elemPtr(dst, es)
	g.emit(asm.StoreMem(asm.R0, 0, asm.R1, asmSize(es)))
	g.emit(asm.LoadMem(asm.R4, asm.R10, i.off, asm.DWord))
	g.emit(asm.Add.Imm(asm.R4, 1))
	g.emit(asm.StoreMem(asm.R10, i.off, asm.R4, asm.DWord))
	g.emit(asm.Ja.Label(loop))
	g.e.label(done)
	g.emit(asm.LoadMem(asm.R0, asm.R10, n.off, asm.DWord))
	g.set(v, asm.R0)
}

// pktSlice compiles s[lo:hi] for a slice of the packet: the same packet end,
// a pointer moved by lo, and the new length. The bytes themselves are
// checked against the end of the packet when they are accessed.
func (g *fgen) pktSlice(v *ssa.Slice) {
	src, dst := g.loc(v.X), g.loc(v)
	g.emit(asm.LoadMem(asm.R2, asm.R10, src.off, asm.DWord)) // ptr
	g.third(asm.R3, src)                                     // len
	over := func(x ssa.Value) {
		// x > len, with a negative x counting as huge.
		if n, ok := g.imm(x); ok {
			g.emit(asm.JLT.Imm(asm.R3, n, g.panicLabel()))
			return
		}
		g.emit(asm.JGT.Reg(g.use(x, asm.R1), asm.R3, g.panicLabel()))
	}
	if v.High != nil {
		over(v.High)
		g.reg(v.High, asm.R3)
	}
	if v.Low != nil {
		over(v.Low)
		if n, ok := g.imm(v.Low); ok {
			g.emit(asm.Add.Imm(asm.R2, n))
			g.emit(asm.Sub.Imm(asm.R3, n))
		} else {
			x := g.use(v.Low, asm.R1)
			// The verifier only lets a pointer into the packet move by
			// a number it knows the range of; the check above was
			// against a length it knows nothing about.
			g.emit(asm.JGT.Imm(x, pktStart, g.panicLabel()))
			g.emit(asm.Add.Reg(asm.R2, x))
			g.emit(asm.Sub.Reg(asm.R3, x))
			// Never taken: it is how the verifier learns that the
			// new length is no larger than the old one.
			g.third(asm.R5, src)
			g.emit(asm.JGT.Reg(asm.R3, asm.R5, g.panicLabel()))
		}
	}
	g.emit(asm.LoadMem(asm.R1, asm.R10, src.off+8, asm.DWord)) // data_end
	g.emit(asm.StoreMem(asm.R10, dst.off, asm.R2, asm.DWord))
	g.emit(asm.StoreMem(asm.R10, dst.off+8, asm.R1, asm.DWord))
	g.emit(asm.StoreMem(asm.R10, dst.off+16, asm.R3, asm.DWord))
	if v.High != nil {
		if n, ok := g.imm(v.High); ok {
			g.pktKnown(v.X, int64(n))
		}
	}
}

// The verifier knows how much of the packet is there from comparisons of
// pointers with data_end, not from what the program knows about lengths.
// Left alone it learns it one access at a time, and a loop that reads a byte
// per round then looks different after every round: everything after the
// loop is checked once for each number of rounds. So where the program has
// established that a packet slice has at least n bytes, the verifier is told
// right away, with a comparison that never fails.

// pktKnown tells the verifier that the packet slice s has at least n bytes.
func (g *fgen) pktKnown(s ssa.Value, n int64) {
	if n <= 0 || n > 0xffff || nilSlice(s) || !(g.entry || g.c.mayPanic(g.f)) {
		return
	}
	l := g.loc(s)
	g.emit(asm.LoadMem(asm.R4, asm.R10, l.off, asm.DWord))
	g.emit(asm.Add.Imm(asm.R4, int32(n)))
	g.emit(asm.LoadMem(asm.R5, asm.R10, l.off+8, asm.DWord))
	g.emit(asm.JGT.Reg(asm.R4, asm.R5, g.panicLabel()))
	if g.pktChecked[s] < n {
		g.pktChecked[s] = n
	}
}

// longEnough looks for "if len(s) < n" on packet slices, and notes for the
// block where s is at least n bytes long that it is.
func (g *fgen) longEnough() {
	g.pktLen = map[*ssa.BasicBlock][]pktLen{}
	for _, b := range g.f.Blocks {
		if len(b.Instrs) == 0 {
			continue
		}
		br, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok {
			continue
		}
		cmp, ok := br.Cond.(*ssa.BinOp)
		if !ok {
			continue
		}
		x, y, op := cmp.X, cmp.Y, cmp.Op
		if _, ok := x.(*ssa.Const); ok {
			// n > len(s) is len(s) < n
			x, y = y, x
			op = map[token.Token]token.Token{token.LSS: token.GTR, token.GTR: token.LSS, token.LEQ: token.GEQ, token.GEQ: token.LEQ}[op]
		}
		call, ok := x.(*ssa.Call)
		if !ok {
			continue
		}
		if bi, ok := call.Common().Value.(*ssa.Builtin); !ok || bi.Name() != "len" {
			continue
		}
		s := call.Common().Args[0]
		c, ok := y.(*ssa.Const)
		if !ok || !isSlice(s.Type()) || !g.sk(s).packet() || c.Value == nil {
			continue
		}
		n := c.Int64()
		var where *ssa.BasicBlock
		switch op {
		case token.LSS: // false: len >= n
			where = b.Succs[1]
		case token.GEQ:
			where = b.Succs[0]
		case token.LEQ: // false: len > n
			where, n = b.Succs[1], n+1
		case token.GTR:
			where, n = b.Succs[0], n+1
		default:
			continue
		}
		if len(where.Preds) == 1 {
			g.pktLen[where] = append(g.pktLen[where], pktLen{s, n})
		}
	}
}

type pktLen struct {
	s ssa.Value
	n int64
}

// pktLong is called at the start of block b.
func (g *fgen) pktLong(b *ssa.BasicBlock) {
	for _, f := range g.pktLen[b] {
		g.pktKnown(f.s, f.n)
	}
}
