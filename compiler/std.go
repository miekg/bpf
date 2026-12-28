package compiler

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"github.com/cilium/ebpf/asm"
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

// stdSource is the functions of those packages that are not written again:
// they are compiled from the standard library's own source, like functions
// of a library, with the unexported functions they call. That is for
// functions that are plain Go as they stand, utf8.RuneLen, where a second
// copy would be just that. The package here has the ones that are not:
// utf8.DecodeRune reads tables in package-level variables.
//
// They are listed, so that a function that is in neither place is said to
// be not available, not found not to compile somewhere in the standard
// library. net/netip has none: nearly all of it is about the pointer in an
// Addr.
var stdSource = map[string][]string{
	"bytes":            {"IndexFunc"},
	"crypto/subtle":    {"ConstantTimeByteEq", "ConstantTimeCompare", "ConstantTimeCopy", "ConstantTimeEq", "ConstantTimeLessOrEq", "ConstantTimeSelect"},
	"encoding/ascii85": {"Encode", "MaxEncodedLen"},
	"encoding/binary":  {"PutUvarint", "PutVarint"},
	"encoding/hex":     {"Encode", "EncodedLen", "DecodedLen"},
	"hash/adler32":     {"Checksum"},
	"slices":           {"BinarySearchFunc", "Compact", "Compare", "CompareFunc", "ContainsFunc", "EqualFunc", "IndexFunc", "IsSorted", "IsSortedFunc", "MaxFunc", "MinFunc"},
	"sort":             {"Ints", "Search", "SearchInts"},
	"time":             {"Duration.Abs", "Duration.Round", "Duration.Truncate"},
	"unicode":          {"IsControl"},
	"unicode/utf16":    {"DecodeRune", "EncodeRune", "IsSurrogate", "RuneLen"},
	"unicode/utf8":     {"RuneLen", "ValidRune", "RuneStart", "EncodeRune", "DecodeRune", "DecodeRuneInString", "DecodeLastRune", "DecodeLastRuneInString", "FullRune", "FullRuneInString"},
}

// stdInternal is where the standard library keeps what its packages share:
// crypto/subtle is a few lines that call crypto/internal/..., and which
// package there is not the same in every release of Go. A package under
// one of these that a package of stdSource imports is loaded with its
// source as well, and all of it can be compiled: nobody calls it but the
// functions that are listed.
var stdInternal = []string{"crypto/internal/"}

// crypto/internal/constanttime.boolToUint8 is the one function there that
// cannot be compiled from its source: the Go compiler puts an instruction
// in its place, and all its body does is panic. A bool is a 0 or a 1 in a
// register already, so here it is the value itself.
func init() {
	intrinsics["crypto/internal/constanttime.boolToUint8"] = func(g *fgen, v *ssa.Call, args []ssa.Value) {
		g.reg(args[0], asm.R0)
		g.set(v, asm.R0)
	}
}

func isStdInternal(path string) bool {
	for _, prefix := range stdInternal {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// stdLoaded reports whether the package of this path is loaded with its
// source, for the functions of it that are compiled from there.
func stdLoaded(path string) bool { return len(stdSource[path]) > 0 || isStdInternal(path) }

// fromSource reports whether fn is a function that is compiled from the
// standard library's source: one that is listed, by its name or as
// Type.Method, or an unexported one, which only the listed ones can reach.
func fromSource(fn *ssa.Function) bool {
	if fn == nil || fn.Pkg == nil || len(fn.Blocks) == 0 {
		return false
	}
	if parent := fn.Parent(); parent != nil {
		return fromSource(parent) // a function literal in one
	}
	path := fn.Pkg.Pkg.Path()
	if isStdInternal(path) {
		return true
	}
	names, ok := stdSource[path]
	if !ok {
		return false
	}
	name := fn.Name()
	if !token.IsExported(name) {
		return true
	}
	if recv := fn.Signature.Recv(); recv != nil {
		t := recv.Type()
		if p, ok := t.(*types.Pointer); ok {
			t = p.Elem()
		}
		named, ok := types.Unalias(t).(*types.Named)
		if !ok {
			return false
		}
		name = named.Obj().Name() + "." + name
	}
	return slices.Contains(names, name)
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
	if fn == nil || fn.Pkg == nil {
		return fn
	}
	path, ok := stdShims[fn.Pkg.Pkg.Path()]
	if !ok {
		return fn
	}
	if fromSource(fn) {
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
