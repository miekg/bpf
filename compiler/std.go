package compiler

import (
	"go/types"

	"golang.org/x/tools/go/ssa"
)

// Packages of the standard library that are written again
//
// Most of what works of the standard library is something the compiler
// emits itself, an intrinsic. A package of many small functions is better
// written in Go: so for the packages below there is one of the same name
// under klib/ in this module, and a call of a function or method of the
// standard one is compiled as a call of the one of that name there. Those
// packages are libraries (see libraries in compiler.go), loaded whenever
// the package they stand in for is imported.
//
// The types have to be laid out alike, since values go from one to the
// other as they are. For unicode/utf8 there are none. net/netip.Addr has a
// pointer in it in the standard library, where here it has a number: see
// klib/netip.
var stdShims = map[string]string{
	"unicode/utf8": BPFPkg + "/klib/utf8",
	"net/netip":    BPFPkg + "/klib/netip",
}

// isNetip reports whether t is one of the types of net/netip: values
// without a pointer in a kernel program, whatever their fields say. The
// word that is a pointer in Go is a number there (klib/netip).
func isNetip(t types.Type) bool {
	n, ok := t.(*types.Named)
	if !ok || n.Obj().Pkg() == nil || n.Obj().Pkg().Path() != "net/netip" {
		return false
	}
	switch n.Obj().Name() {
	case "Addr", "Prefix", "AddrPort":
		return true
	}
	return false
}

// shim gives the function that is compiled in place of fn, a function of a
// package that is written again here, or fn itself.
func (c *compiler) shim(fn *ssa.Function) *ssa.Function {
	if fn == nil || len(fn.Blocks) > 0 || fn.Pkg == nil {
		return fn
	}
	path, ok := stdShims[fn.Pkg.Pkg.Path()]
	if !ok {
		return fn
	}
	if s, ok := c.shims[fn]; ok {
		return s
	}
	if c.shims == nil {
		c.shims = map[*ssa.Function]*ssa.Function{}
	}
	c.shims[fn] = fn
	pkg := fn.Prog.ImportedPackage(path)
	if pkg == nil {
		return fn
	}
	recv := fn.Signature.Recv()
	if recv == nil {
		if s := pkg.Func(fn.Name()); s != nil {
			c.shims[fn] = s
		}
		return c.shims[fn]
	}
	// A method: of the type of the same name.
	t := recv.Type()
	ptr, isPtr := t.(*types.Pointer)
	if isPtr {
		t = ptr.Elem()
	}
	named, ok := t.(*types.Named)
	if !ok {
		return fn
	}
	tn := pkg.Type(named.Obj().Name())
	if tn == nil {
		return fn
	}
	var st types.Type = tn.Type()
	if isPtr {
		st = types.NewPointer(st)
	}
	if types.NewMethodSet(st).Lookup(pkg.Pkg, fn.Name()) == nil {
		return fn // not written here
	}
	if s := fn.Prog.LookupMethod(st, pkg.Pkg, fn.Name()); s != nil && len(s.Blocks) > 0 {
		c.shims[fn] = s
	}
	return c.shims[fn]
}

// static is the function a call names, if it names one: StaticCallee, with
// the functions that are written again here in place of the standard ones.
func (c *compiler) static(com *ssa.CallCommon) *ssa.Function {
	return c.shim(com.StaticCallee())
}
