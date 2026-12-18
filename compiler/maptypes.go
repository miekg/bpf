package compiler

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/tools/go/ssa"
)

// The less common kinds of map, each written as the Go construct that comes
// closest:
//
//	//bpf:queue, //bpf:stack   a buffered channel that both sides send to and receive from
//	//bpf:bloom                a set, map[K]struct{}
//	map[K]map[K2]V             a map of maps
//	[N]func(ctx) R             an array of programs, called as a tail call
//	bpf.DevMap, CPUMap, XSKMap where XDP can send a packet

// redirectMaps are the types of package bpf that stand for a map an XDP
// program redirects packets through.
var redirectMaps = map[string]ebpf.MapType{
	"DevMap": ebpf.DevMap,
	"CPUMap": ebpf.CPUMap,
	"XSKMap": ebpf.XSKMap,
}

// bloomMap makes m, declared as map[K]struct{} with //bpf:bloom, a bloom
// filter.
func (c *compiler) bloomMap(m *Map, t *types.Map) {
	m.Type = ebpf.BloomFilter
	if c.sizes.Sizeof(t.Elem()) != 0 {
		c.errorf(m.Pos, "map %s: a //bpf:bloom map is a set, map[K]struct{}", m.Name)
	}
	if c.plain(t.Key()) && c.sizes.Sizeof(t.Key()) == 0 {
		c.errorf(m.Pos, "map %s: a set of values without a size", m.Name)
	}
}

// mapOfMaps makes m, declared as map[K]map[K2]V, a map of maps. The inner
// maps are hash maps; userland makes them and puts them in.
func (c *compiler) mapOfMaps(m *Map, inner *types.Map, array bool) {
	m.Type = ebpf.HashOfMaps
	if array {
		m.Type = ebpf.ArrayOfMaps
		if b, ok := m.Key.Underlying().(*types.Basic); !ok || b.Info()&types.IsInteger == 0 || c.sizes.Sizeof(m.Key) != 4 {
			c.errorf(m.Pos, "map %s: a //bpf:array map is indexed by uint32", m.Name)
		}
	}
	in := &Map{Name: m.Name + "_inner", Type: ebpf.Hash, Key: inner.Key(), Value: inner.Elem(), MaxEntries: 1024, Pos: m.Pos, outer: m}
	if p, ok := in.Value.Underlying().(*types.Pointer); ok {
		in.Value, in.ValuePtr = p.Elem(), true
	}
	if !c.plain(in.Key) || !c.plain(in.Value) {
		c.errorf(m.Pos, "map %s: the maps in it must have keys and values made of integers, bools, arrays and structs only", m.Name)
		in.Key, in.Value = types.Typ[types.Uint32], types.Typ[types.Uint32]
	}
	in.KeySize = uint32(c.sizes.Sizeof(in.Key))
	in.ValueSize = uint32(c.sizes.Sizeof(in.Value))
	m.Inner = in
}

// specialMap recognises the package-level variables that are a map without
// being a Go map or channel: an array of functions and the redirect maps of
// package bpf. vs is the declaration and i the variable's place in it.
func (c *compiler) specialMap(obj *types.Var, name *ast.Ident, capacity int64, vs *ast.ValueSpec, i int) *Map {
	if arr, ok := obj.Type().Underlying().(*types.Array); ok {
		sig, ok := arr.Elem().Underlying().(*types.Signature)
		if !ok {
			return nil
		}
		m := &Map{Name: obj.Name(), Type: ebpf.ProgramArray, KeySize: 4, ValueSize: 4, MaxEntries: uint32(arr.Len()), Pos: name.Pos(), Sig: sig, Progs: map[uint32]string{}}
		if arr.Len() == 0 {
			c.errorf(name.Pos(), "%s: an array of programs needs at least one slot", m.Name)
		}
		if len(vs.Values) == len(vs.Names) {
			c.progSlots(m, vs.Values[i])
		}
		return m
	}
	n, ok := obj.Type().(*types.Named)
	if !ok || n.Obj().Pkg() == nil || n.Obj().Pkg().Path() != BPFPkg {
		return nil
	}
	t, ok := redirectMaps[n.Obj().Name()]
	if !ok {
		return nil
	}
	m := &Map{Name: obj.Name(), Type: t, KeySize: 4, ValueSize: 4, MaxEntries: 64, Pos: name.Pos()}
	if i < len(vs.Values) {
		// var ports = bpf.NewDevMap(n)
		if call, ok := vs.Values[i].(*ast.CallExpr); ok && len(call.Args) == 1 {
			if tv, ok := c.pkg.TypesInfo.Types[call.Args[0]]; ok && tv.Value != nil {
				if n, ok := constant.Int64Val(constant.ToInt(tv.Value)); ok && n > 0 {
					m.MaxEntries = uint32(n)
				}
			} else {
				c.errorf(call.Args[0].Pos(), "the size must be a constant")
			}
		}
	}
	return m
}

// progSlots reads the initial value of an array of programs,
//
//	var stages = [4]func(*bpf.XDP) uint32{1: parseV4, 2: parseV6}
//
// whose slots the generated Load fills in.
func (c *compiler) progSlots(m *Map, e ast.Expr) {
	lit, ok := ast.Unparen(e).(*ast.CompositeLit)
	if !ok {
		c.errorf(e.Pos(), "%s: the initial value of an array of programs is a list of the package's programs", m.Name)
		return
	}
	next := int64(0)
	for _, el := range lit.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			tv := c.pkg.TypesInfo.Types[kv.Key]
			i, isInt := int64(0), false
			if tv.Value != nil {
				i, isInt = constant.Int64Val(constant.ToInt(tv.Value))
			}
			if !isInt {
				c.errorf(kv.Key.Pos(), "the index must be a constant")
				return
			}
			next, el = i, kv.Value
		}
		id, _ := ast.Unparen(el).(*ast.Ident)
		var fn *types.Func
		if id != nil {
			fn, _ = c.pkg.TypesInfo.Uses[id].(*types.Func)
		}
		if id != nil && id.Name == "nil" {
			next++
			continue
		}
		if fn == nil || fn.Pkg() != c.pkg.Types {
			c.errorf(el.Pos(), "%s: slot %d must be a program of this package", m.Name, next)
			return
		}
		m.Progs[uint32(next)] = fn.Name()
		next++
	}
}

// checkProgSlots reports the slots of arrays of programs that name a
// function which is not a program.
func (c *compiler) checkProgSlots(res *Result) {
	progs := map[string]*Program{}
	for _, p := range res.Progs {
		progs[p.Name] = p
	}
	for _, m := range res.Maps {
		var kind *Program
		for slot := range m.MaxEntries {
			name, ok := m.Progs[slot]
			if !ok {
				continue
			}
			p := progs[name]
			if p == nil {
				c.errorf(m.Pos, "%s: slot %d: %s is not a program; mark it with the //bpf: directive of the programs that call it", m.Name, slot, name)
				continue
			}
			if kind != nil && kind.Type != p.Type {
				c.errorf(m.Pos, "%s: %s is a %s program and %s a %s program; the programs in one array are of one kind", m.Name, kind.Name, kind.Kind, p.Name, p.Kind)
			}
			kind = p
		}
	}
}

// word reports whether a value of kind k is one machine word that is kept
// like an integer. The map found in a map of maps is one: a pointer.
func word(k kind) bool { return k == kScalar || k == kHandle }

// innerOf returns the map that v, a value of map type, was looked up in:
// v is m[k] for a map of maps m.
func (g *fgen) innerOf(v ssa.Value) (*Map, bool) {
	if ex, ok := v.(*ssa.Extract); ok {
		v = ex.Tuple // inner, ok := m[k]
	}
	l, ok := v.(*ssa.Lookup)
	if !ok {
		return nil, false
	}
	if _, isMap := l.X.Type().Underlying().(*types.Map); !isMap {
		return nil, false
	}
	u, ok := l.X.(*ssa.UnOp)
	if !ok || u.Op != token.MUL {
		return nil, false
	}
	gl, ok := u.X.(*ssa.Global)
	if !ok {
		return nil, false
	}
	obj, _ := gl.Object().(*types.Var)
	if m := g.c.maps[obj]; m != nil && m.Inner != nil {
		return m.Inner, true
	}
	return nil, false
}

// mapArg puts the map m, which the program names with v, in r. A map out of
// a map of maps can be nil, which is where this jumps to absent.
func (g *fgen) mapArg(m *Map, v ssa.Value, r asm.Register, absent string) {
	if m.outer == nil {
		g.mapPtr(m, r)
		return
	}
	g.reg(v, r)
	g.emit(asm.JEq.Imm(r, 0, absent))
}

// push compiles a send on a //bpf:queue or //bpf:stack channel, or adding
// to a //bpf:bloom set. R0 is 0 if there was room.
func (g *fgen) push(m *Map, x ssa.Value) {
	g.ptrTo(x, asm.R2)
	g.mapPtr(m, asm.R1)
	g.emit(asm.Mov.Imm(asm.R3, 0))
	g.emit(asm.FnMapPushElem.Call())
}

// selectRecv compiles the receive that does not wait,
//
//	select {
//	case x := <-q:
//	default:
//	}
//
// on a //bpf:queue or //bpf:stack channel. The default branch runs when
// there is nothing in it.
func (g *fgen) selectRecv(v *ssa.Select) {
	m := g.mapOf(v.States[0].Chan)
	if m == nil {
		return
	}
	if m.Type != ebpf.Queue && m.Type != ebpf.Stack {
		g.errorf("channel %s carries events to userland and cannot be received from in BPF; a //bpf:queue or //bpf:stack channel can", m.Name)
		return
	}
	// The result tuple is (index int, recvOk bool, value).
	dst := g.loc(v)
	val := loc{off: dst.off + 16, size: g.slotSize(m.Value)}
	g.zero(val)
	g.emit(asm.Mov.Reg(asm.R2, asm.R10))
	g.emit(asm.Add.Imm(asm.R2, int32(val.off)))
	g.mapPtr(m, asm.R1)
	g.emit(asm.FnMapPopElem.Call())
	empty, done := g.e.newLabel(g.name), g.e.newLabel(g.name)
	g.emit(asm.JNE.Imm(asm.R0, 0, empty))
	if g.kindOf(m.Value) == kScalar {
		if _, signed := g.intInfo(m.Value); signed {
			g.emit(asm.LoadMem(asm.R1, asm.R10, val.off, asmSize(g.memSize(m.Value))))
			g.norm(asm.R1, m.Value)
			g.emit(asm.StoreMem(asm.R10, val.off, asm.R1, asm.DWord))
		}
	}
	g.emit(storeImm(dst.off, 0))
	g.emit(storeImm(dst.off+8, 1))
	g.emit(asm.Ja.Label(done))
	g.e.label(empty)
	g.zero(val) // the kernel may have written to it
	g.emit(storeImm(dst.off, -1))
	g.emit(storeImm(dst.off+8, 0))
	g.e.label(done)
}

// bloomHas compiles _, ok := set[k] on a //bpf:bloom set.
func (g *fgen) bloomHas(m *Map, v *ssa.Lookup) {
	if !v.CommaOk {
		return // the value is struct{}
	}
	// The kernel declares that it may write what it is given, so it gets
	// a copy.
	size := g.memSize(m.Key)
	tmp := g.temp(int(size+7) &^ 7)
	g.zero(tmp)
	base, off := g.mem(v.Index)
	if g.kindOf(m.Key) == kScalar {
		g.emit(asm.LoadMem(asm.R1, base, off, asm.DWord))
		g.emit(asm.StoreMem(asm.R10, tmp.off, asm.R1, asm.DWord))
	} else {
		g.copyMem(asm.R10, tmp.off, base, off, size, g.alignOf(m.Key))
	}
	g.emit(asm.Mov.Reg(asm.R2, asm.R10))
	g.emit(asm.Add.Imm(asm.R2, int32(tmp.off)))
	g.mapPtr(m, asm.R1)
	g.emit(asm.FnMapPeekElem.Call())
	dst := g.loc(v)
	has := g.e.newLabel(g.name)
	g.emit(asm.Mov.Imm(asm.R1, 1))
	g.emit(asm.JEq.Imm(asm.R0, 0, has))
	g.emit(asm.Mov.Imm(asm.R1, 0))
	g.e.label(has)
	g.emit(asm.StoreMem(asm.R10, dst.off, asm.R1, asm.DWord))
}

// redirect compiles m.Redirect(slot, fallback) on a bpf.DevMap, CPUMap or
// XSKMap: bpf_redirect_map.
func redirect(g *fgen, v *ssa.Call, args []ssa.Value) {
	var m *Map
	if gl, ok := args[0].(*ssa.Global); ok {
		if obj, ok := gl.Object().(*types.Var); ok {
			m = g.c.maps[obj]
		}
	}
	if m == nil {
		g.errorf("Redirect is called on a package-level bpf.DevMap, bpf.CPUMap or bpf.XSKMap variable")
		return
	}
	if g.c.progType != ebpf.XDP {
		g.errorf("%s.Redirect: only an XDP program can redirect a packet through a map", m.Name)
		return
	}
	g.reg(args[2], asm.R3)
	g.reg(args[1], asm.R2)
	g.mapPtr(m, asm.R1)
	g.emit(asm.FnRedirectMap.Call())
	g.result(v)
}

func init() {
	for name := range redirectMaps {
		intrinsics["(*"+BPFPkg+"."+name+").Redirect"] = redirect
	}
}
