// Package compiler turns the //go:build bpf files of a Go package into eBPF
// programs and map definitions.
//
// The pipeline is: go/packages (with the bpf tag) -> go/types -> go/ssa ->
// cilium/ebpf asm instructions. There is no LLVM or C step.
package compiler

import (
	"errors"
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/constant"
	"go/token"
	"go/types"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/miekg/bpf"
	"github.com/miekg/bpf/rt"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// BPFPkg is the import path of the kernel-side API package.
const BPFPkg = "github.com/miekg/bpf"

// Tag is the build tag that marks kernel-side files.
const Tag = "bpf"

// Map describes a package-level map or channel variable.
type Map struct {
	Name       string       // Go variable name
	Type       ebpf.MapType // Hash, LRUHash, PerCPUHash, LRUCPUHash or RingBuf
	Key        types.Type   // nil for channels
	Value      types.Type   // element type (pointer removed for map[K]*V)
	ValuePtr   bool         // declared as map[K]*V
	PerCPU     bool         // //bpf:percpu: one value per CPU
	Object     string       // the kernel struct a per-object map is keyed by, or ""
	Hidden     bool         // made by the compiler: the timers of time.AfterFunc
	Flags      uint32       // map creation flags
	KeySize    uint32
	ValueSize  uint32
	MaxEntries uint32
	Pos        token.Pos

	// Inner describes the maps a map of maps holds; outer is set on that
	// description and names the map of maps.
	Inner *Map
	outer *Map

	// For an array of programs: the type of the functions, and the
	// programs its declaration puts in it, by slot.
	Sig   *types.Signature
	Progs map[uint32]string
}

// sockAddrHooks are the points a cgroup socket address program can attach
// to.
var sockAddrHooks = map[string]ebpf.AttachType{
	"connect4":     ebpf.AttachCGroupInet4Connect,
	"connect6":     ebpf.AttachCGroupInet6Connect,
	"bind4":        ebpf.AttachCGroupInet4Bind,
	"bind6":        ebpf.AttachCGroupInet6Bind,
	"sendmsg4":     ebpf.AttachCGroupUDP4Sendmsg,
	"sendmsg6":     ebpf.AttachCGroupUDP6Sendmsg,
	"recvmsg4":     ebpf.AttachCGroupUDP4Recvmsg,
	"recvmsg6":     ebpf.AttachCGroupUDP6Recvmsg,
	"getpeername4": ebpf.AttachCgroupInet4GetPeername,
	"getpeername6": ebpf.AttachCgroupInet6GetPeername,
	"getsockname4": ebpf.AttachCgroupInet4GetSockname,
	"getsockname6": ebpf.AttachCgroupInet6GetSockname,
}

// attachTo is the kernel function or tracepoint a BTF-typed program is
// checked against when it is loaded.
func (p *Program) attachTo() string {
	if p.Type == ebpf.Tracing || p.Type == ebpf.LSM {
		return p.Attach
	}
	return ""
}

// flags are the flags the program is loaded with.
func (p *Program) flags() uint32 {
	if p.Sleepable {
		return 1 << 4 // BPF_F_SLEEPABLE
	}
	return 0
}

// DataMap is the name of the array map that holds the package-level
// variables.
const DataMap = "pkgdata"

// RoDataMap is the name of the array map that holds what a helper of the
// kernel wants in memory that cannot change: the formats of bpf.Sprintf. It
// is frozen when it is loaded. The name is the one loaders know such a map
// by: it is what makes cilium/ebpf freeze it.
const RoDataMap = ".rodata"

// Global is a package-level variable used by kernel code. It lives in the
// DataMap, which userland maps into its own memory.
type Global struct {
	Name   string
	Type   types.Type
	Offset int64
	Size   int64
	Pos    token.Pos

	// Lib is set for a variable of a library, to the name of its package:
	// it has its place in the data map like the others, but it is the
	// library's own, and userland is given no way to it.
	Lib string
}

// Program is one compiled entry point.
type Program struct {
	Name   string
	Kind   string // the //bpf: directive: xdp, tc, tracepoint, kprobe, ...
	Attach string // its argument: a tracepoint, a function, a direction, a hook
	Type   ebpf.ProgramType

	// AttachType is the kernel attach type, for the program types that
	// have one. fentry, fexit, tp_btf and lsm programs are also type-checked
	// against the function or tracepoint in Attach when they are loaded.
	AttachType ebpf.AttachType
	Insns      asm.Instructions

	// Sleepable says that the program may wait, for memory to be paged in
	// for example: the directive ends in .s.
	Sleepable bool

	// Relos lists the instructions that add a kernel struct field offset,
	// to be filled in from the running kernel's BTF when loading.
	Relos []rt.Relo

	// Lines maps instructions back to source lines and Funcs names the
	// functions in the instruction stream. Both are handed to the kernel,
	// which quotes the source line in verifier errors.
	Lines []rt.Line
	Funcs []rt.Func
}

// Result is the output of compiling one package.
type Result struct {
	PkgName string
	PkgPath string
	License string
	Maps    []*Map
	Progs   []*Program

	// Globals are the package-level variables, DataInit their initial
	// memory image.
	Globals  []*Global
	DataInit []byte

	// RoData is the contents of the read-only data map.
	RoData []byte

	pkg *packages.Package

	// What the object file needs to describe to a loader: the Go
	// declarations of the kernel structs, by their kernel name, and of the
	// kernel functions.
	kernel map[string]*types.Struct
	kfuncs map[string]*types.Signature
}

// CollectionSpec returns the compiled package in the form cilium/ebpf loads.
// Kernel struct field offsets are resolved against the running kernel.
func (r *Result) CollectionSpec() (*ebpf.CollectionSpec, error) {
	spec := &ebpf.CollectionSpec{
		Maps:     map[string]*ebpf.MapSpec{},
		Programs: map[string]*ebpf.ProgramSpec{},
	}
	for _, m := range r.Maps {
		if m.Hidden {
			spec.Maps[m.Name] = rt.TimerMapSpec(m.Name, m.MaxEntries)
			continue
		}
		ms := &ebpf.MapSpec{
			Name:       m.Name,
			Type:       m.Type,
			KeySize:    m.KeySize,
			ValueSize:  m.ValueSize,
			MaxEntries: m.MaxEntries,
			Flags:      m.Flags,
		}
		if m.Type == ebpf.RingBuf {
			ms.ValueSize = 0 // records are sized per send
		}
		if in := m.Inner; in != nil {
			ms.InnerMap = &ebpf.MapSpec{Name: in.Name, Type: in.Type, KeySize: in.KeySize, ValueSize: in.ValueSize, MaxEntries: in.MaxEntries}
		}
		for slot := range m.MaxEntries {
			if name, ok := m.Progs[slot]; ok {
				ms.Contents = append(ms.Contents, ebpf.MapKV{Key: slot, Value: name})
			}
		}
		if m.Value != nil && hasMutex(m.Value) {
			// The kernel finds the lock by the type of the value.
			ms.Key, _ = btfOf(r.pkg.TypesSizes, m.Key)
			ms.Value, _ = btfOf(r.pkg.TypesSizes, m.Value)
			if ms.Key == nil || ms.Value == nil {
				return nil, fmt.Errorf("map %s: its key and value cannot be described to the kernel, which a value with a sync.Mutex needs", m.Name)
			}
		}
		if m.Object != "" {
			// The kernel wants the types of a per-object map. Its key
			// is the file descriptor that userland names the object by.
			ms.Key = &btf.Int{Name: "int32", Size: 4, Encoding: btf.Signed}
			if ms.Value, _ = btfOf(r.pkg.TypesSizes, m.Value); ms.Value == nil {
				return nil, fmt.Errorf("map %s: the value type %s cannot be described to the kernel", m.Name, m.Value)
			}
		}
		spec.Maps[m.Name] = ms
	}
	if len(r.DataInit) > 0 {
		spec.Maps[DataMap] = rt.DataMapSpec(DataMap, r.DataInit)
	}
	if len(r.RoData) > 0 {
		spec.Maps[RoDataMap] = rt.RoDataMapSpec(RoDataMap, r.RoData)
	}
	for _, p := range r.Progs {
		insns := make(asm.Instructions, len(p.Insns))
		copy(insns, p.Insns)
		if err := rt.Relocate(insns, p.Relos); err != nil {
			return nil, fmt.Errorf("%s: %w", p.Name, err)
		}
		rt.Annotate(insns, p.Lines, p.Funcs)
		spec.Programs[p.Name] = &ebpf.ProgramSpec{
			Name:         p.Name,
			Type:         p.Type,
			AttachType:   p.AttachType,
			AttachTo:     p.attachTo(),
			Flags:        p.flags(),
			Instructions: insns,
			License:      r.License,
		}
	}
	return spec, nil
}

type compiler struct {
	fset  *token.FileSet
	pkg   *packages.Package
	spkg  *ssa.Package
	libs  map[*ssa.Package]bool // the libraries: imported packages whose functions are compiled as well
	sizes types.Sizes
	maps  map[*types.Var]*Map
	errs  []error
	seen  map[string]bool

	btfProg     bool                     // the program being compiled is fentry, fexit, tp_btf or lsm
	panicResult int64                    // what its entry function returns on a panic
	kfuncs      map[*ssa.Function]string // //bpf:kfunc functions and their kernel names
	globalFn    map[*ssa.Function]bool   // //bpf:global functions, see global.go
	ctxType     types.Type               // the context parameter of the program being compiled
	progType    ebpf.ProgramType         // and its type
	attachType  ebpf.AttachType
	sleepable   bool                           // and whether it may sleep
	ctxName     string                         // and what the kernel calls its struct
	loops       map[*ssa.Function][]*rangeLoop // per program
	iterLoops   bool                           // range loops of the program being compiled use the iterator
	panicky     map[*ssa.Function]bool         // see mayPanic
	recovering  map[*ssa.Function]bool         // see recovers
	timers      *Map                           // the map with the timers of time.AfterFunc, one for each place it is called
	timerIndex  map[*ssa.Function]uint32       // which timer is for which function
	progTimers  []*ssa.Function                // the functions the program being compiled sets timers for
	timerFlag   int64                          // where in the data map that program notes that its timers are made
	progName    string                         // and its name
	anyTimers   *bool                          // see usesTimers
	sliceMemo   map[sliceKey]*sliceInfo        // see slices
	fnIDs       map[string][]int               // functions that are passed to functions: see funcvals.go
	fnTable     []boundFn
	shims       map[*ssa.Function]*ssa.Function // see std.go
	boxedTypes  []types.Type                    // types that are put into interfaces: see ifaces.go
	boxedDone   bool
	errIDs      map[*ssa.Call]int64 // the numbers of errors
	sentinels   map[*ssa.Global]int64
	errNames    map[string]int64
	strings     map[string]int64           // format strings placed in the data map
	sources     map[string][]string        // source files, by line
	kernel      map[*types.TypeName]string // //bpf:kernel structs
	inits       map[*types.Var]ast.Expr    // initialisers of package-level variables
	initInfo    map[*types.Var]*types.Info // and, for those of libraries, the types of what is in them
	globals     map[*types.Var]*Global
	globalsL    []*Global
	data        []byte
	rodata      []byte           // the read-only data map
	consts      map[string]int64 // strings placed there
}

func (c *compiler) errorf(pos token.Pos, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	// One report per message and line: a single unsupported construct
	// usually trips several instructions.
	key := msg
	if pos.IsValid() {
		p := c.fset.Position(pos)
		key = fmt.Sprintf("%s:%d: %s", p.Filename, p.Line, msg)
		msg = p.String() + ": " + msg
	}
	if c.seen[key] {
		return
	}
	c.seen[key] = true
	c.errs = append(c.errs, errors.New(msg))
}

// mainPkg is the package being compiled. Functions of other packages get
// the name of theirs in front (see funcName).
var mainPkg *ssa.Package

// pkgLabels is the name each library goes by in the names of its functions:
// the name of the package, or more of its path where two have the same one.
var pkgLabels map[*ssa.Package]string

// libraries returns the import paths of the libraries that pkg and the
// libraries among loaded import: packages of the same module that are not
// part of the tool itself, and of this module pkt and what is under klib/. The functions of a
// library are compiled like those of the package: it is kernel-side code
// that is shared.
func libraries(pkg *packages.Package, loaded []*packages.Package) []string {
	module := ""
	if pkg.Module != nil {
		module = pkg.Module.Path + "/"
	}
	isLib := func(path string) bool {
		for _, tool := range []string{"/rt", "/compiler", "/cmd"} {
			if path == BPFPkg+tool || strings.HasPrefix(path, BPFPkg+tool+"/") {
				return false
			}
		}
		return path != pkg.PkgPath && (path == BPFPkg+"/pkt" || strings.HasPrefix(path, BPFPkg+"/klib/") || module != "" && strings.HasPrefix(path, module))
	}
	found := map[string]bool{}
	for _, p := range loaded {
		std := stdLoaded(p.PkgPath)
		if p != pkg && !isLib(p.PkgPath) && p.PkgPath != BPFPkg && !std {
			continue
		}
		if rangesString(p) {
			found[langPkg] = true // what such a loop calls: strrange.go
		}
		for path := range p.Imports {
			if isLib(path) || path == BPFPkg {
				found[path] = true // of bpf itself: packet.go
			}
			// A package of the standard library that is written
			// again here, or that has functions that are compiled
			// from its own source: see std.go.
			if shim, ok := stdShims[path]; ok {
				found[shim] = true
			}
			if len(stdSource[path]) > 0 {
				found[path] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(found))
}

// ours reports whether fn is a function the compiler compiles: one of the
// package or of a library, with a body.
func (c *compiler) ours(fn *ssa.Function) bool {
	if fn == nil || len(fn.Blocks) == 0 {
		return false
	}
	if o := fn.Origin(); o != nil {
		fn = o // an instance of a generic function
	}
	pkg := fn.Pkg
	if pkg == nil && fn.Synthetic != "" {
		// What go/ssa makes for x.Method and T.Method as values: a
		// function that calls the method.
		if m, ok := fn.Object().(*types.Func); ok && m.Pkg() != nil {
			pkg = fn.Prog.Package(m.Pkg())
		}
	}
	if pkg != nil && pkg.Pkg.Path() == BPFPkg {
		// Package bpf itself: what it has in packet.go is a library,
		// the rest is what the compiler knows by name.
		pos := fn.Pos()
		if obj := fn.Object(); obj != nil {
			pos = obj.Pos()
		}
		return c.libs[pkg] && filepath.Base(c.fset.Position(pos).Filename) == "packet.go"
	}
	if pkg != nil && stdLoaded(pkg.Pkg.Path()) {
		// Of the standard library: only what is compiled from its
		// source.
		return c.libs[pkg] && fromSource(fn)
	}
	return pkg != nil && (pkg == c.spkg || c.libs[pkg])
}

// Compile loads the package in dir with the bpf build tag and compiles every
// function carrying a //bpf: directive.
func Compile(dir string) (*Result, error) {
	cfg := &packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles |
			packages.NeedImports | packages.NeedTypes | packages.NeedTypesSizes |
			packages.NeedSyntax | packages.NeedTypesInfo | packages.NeedModule,
		Dir:        dir,
		BuildFlags: []string{"-tags=" + Tag},
	}
	pkgs, err := packages.Load(cfg, ".")
	if err != nil {
		return nil, err
	}
	if len(pkgs) != 1 {
		return nil, fmt.Errorf("expected one package in %s, found %d", dir, len(pkgs))
	}
	pkg := pkgs[0]
	// Libraries: packages of kernel-side code that the package imports.
	// Their functions are compiled like its own, so they are loaded with
	// their source too, which a second look at the imports asks for.
	main := 0
	for libs := libraries(pkg, pkgs); len(libs) > 0; {
		if pkgs, err = packages.Load(cfg, append([]string{"."}, libs...)...); err != nil {
			return nil, err
		}
		main = slices.IndexFunc(pkgs, func(p *packages.Package) bool { return p.PkgPath == pkg.PkgPath })
		if main < 0 {
			return nil, fmt.Errorf("%s is gone on a second look", pkg.PkgPath)
		}
		pkg = pkgs[main]
		more := libraries(pkg, pkgs)
		if len(more) == len(libs) {
			break
		}
		libs = more
	}
	var errs []error
	for _, p := range pkgs {
		for _, e := range p.Errors {
			errs = append(errs, e)
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}

	prog, spkgs := ssautil.Packages(pkgs, ssa.InstantiateGenerics)
	prog.Build()
	mainPkg = spkgs[main]
	pkgLabels = map[*ssa.Package]string{}
	taken := map[string]bool{}
	byPath := slices.Clone(spkgs)
	slices.SortStableFunc(byPath, func(a, b *ssa.Package) int { return len(a.Pkg.Path()) - len(b.Pkg.Path()) })
	for _, sp := range byPath {
		label := sp.Pkg.Name()
		for parts := strings.Split(sp.Pkg.Path(), "/"); taken[label]; {
			if len(parts) > 1 {
				parts = parts[:len(parts)-1]
				label = parts[len(parts)-1] + "_" + label
			} else {
				label += "_"
			}
		}
		taken[label] = true
		pkgLabels[sp] = label
	}

	c := &compiler{
		fset:  pkg.Fset,
		pkg:   pkg,
		spkg:  spkgs[main],
		libs:  map[*ssa.Package]bool{},
		sizes: pkg.TypesSizes,
		maps:  map[*types.Var]*Map{},
		seen:  map[string]bool{},

		sources:    map[string][]string{},
		kfuncs:     map[*ssa.Function]string{},
		globalFn:   map[*ssa.Function]bool{},
		loops:      map[*ssa.Function][]*rangeLoop{},
		panicky:    map[*ssa.Function]bool{},
		recovering: map[*ssa.Function]bool{},
		sliceMemo:  map[sliceKey]*sliceInfo{},
		strings:    map[string]int64{},
		consts:     map[string]int64{},
		kernel:     map[*types.TypeName]string{},
		inits:      map[*types.Var]ast.Expr{},
		globals:    map[*types.Var]*Global{},
	}
	for i, sp := range spkgs {
		c.libs[sp] = i != main
		if i != main {
			c.libraryVars(pkgs[i])
		}
	}
	res := &Result{PkgName: pkg.Name, PkgPath: pkg.PkgPath, License: "GPL", pkg: pkg}

	type entry struct {
		decl         *ast.FuncDecl
		kind, attach string
	}
	var entries []entry

	// The types first: a map declaration can refer to a //bpf:kernel struct
	// that is declared after it.
	for _, file := range pkg.Syntax {
		for _, decl := range file.Decls {
			if d, ok := decl.(*ast.GenDecl); ok && d.Tok == token.TYPE {
				c.collectKernelTypes(d)
			}
		}
	}
	for _, file := range pkg.Syntax {
		for _, cg := range file.Comments {
			for _, cm := range cg.List {
				if rest, ok := strings.CutPrefix(cm.Text, "//bpf:license "); ok {
					res.License = strings.TrimSpace(rest)
				}
			}
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				if d.Tok == token.VAR {
					c.collectVars(d, res)
				}
			case *ast.FuncDecl:
				dirs := directives(d.Doc)
				if len(dirs) == 0 {
					continue
				}
				kind, attach, _ := strings.Cut(dirs[0], " ")
				if kind == "kfunc" {
					// A function of the kernel, under its own name unless
					// the directive gives one.
					name := strings.TrimSpace(attach)
					if name == "" {
						name = d.Name.Name
					}
					if obj, ok := pkg.TypesInfo.Defs[d.Name].(*types.Func); ok {
						if fn := prog.FuncValue(obj); fn != nil {
							c.kfuncs[fn] = name
						}
					}
					continue
				}
				if kind == "global" {
					if obj, ok := pkg.TypesInfo.Defs[d.Name].(*types.Func); ok {
						if fn := prog.FuncValue(obj); fn != nil {
							c.globalFn[fn] = true
						}
					}
					continue
				}
				entries = append(entries, entry{d, kind, strings.TrimSpace(attach)})
			}
		}
	}

	for _, e := range entries {
		p := &Program{Name: e.decl.Name.Name, Kind: e.kind, Attach: e.attach}
		if kind, ok := strings.CutSuffix(e.kind, ".s"); ok {
			// A program that may sleep. Only where the kernel code it
			// runs in may sleep too.
			switch kind {
			case "fentry", "fexit", "lsm", "uprobe", "uretprobe", "iter":
				p.Kind, e.kind, p.Sleepable = kind, kind, true
			default:
				c.errorf(e.decl.Pos(), "//bpf:%s: only fentry, fexit, lsm, uprobe, uretprobe and iter programs can be sleepable", e.kind)
				continue
			}
		}
		switch e.kind {
		case "xdp":
			p.Type = ebpf.XDP
		case "socket_filter":
			// Sees the packets a socket receives and says how much of
			// each to keep.
			p.Type = ebpf.SocketFilter
		case "sockops":
			// Runs at the events in the life of the TCP connections of
			// the processes in a cgroup.
			p.Type = ebpf.SockOps
			p.AttachType = ebpf.AttachCGroupSockOps
		case "sk_msg":
			// Runs on what the sockets in a socket map send. The map
			// is named in the directive.
			p.Type = ebpf.SkMsg
			p.AttachType = ebpf.AttachSkMsgVerdict
			if e.attach == "" {
				c.errorf(e.decl.Pos(), "//bpf:sk_msg needs the map of sockets whose messages it sees, for example //bpf:sk_msg conns")
			}
		case "sk_lookup":
			// Picks the socket for an incoming connection or datagram
			// that the kernel is looking up a socket for.
			p.Type = ebpf.SkLookup
			p.AttachType = ebpf.AttachSkLookup
		case "iter":
			// Runs once for every object of a kind the kernel has (every
			// task, every open file, ...) when userland reads from it.
			p.Type = ebpf.Tracing
			p.AttachType = ebpf.AttachTraceIter
			p.Attach = strings.TrimPrefix(p.Attach, "bpf_iter_")
			if e.attach == "" {
				c.errorf(e.decl.Pos(), "//bpf:iter needs what to go through, for example //bpf:iter task")
			}
		case "tracepoint":
			p.Type = ebpf.TracePoint
			if g, n, ok := strings.Cut(e.attach, "/"); !ok || g == "" || n == "" {
				c.errorf(e.decl.Pos(), "//bpf:tracepoint needs group/name, for example //bpf:tracepoint syscalls/sys_enter_execve")
			}
		case "raw_tracepoint":
			p.Type = ebpf.RawTracepoint
			if e.attach == "" {
				c.errorf(e.decl.Pos(), "//bpf:raw_tracepoint needs a tracepoint name, for example //bpf:raw_tracepoint sched_process_exec")
			}
		case "kprobe", "kretprobe":
			p.Type = ebpf.Kprobe
			if e.attach == "" {
				c.errorf(e.decl.Pos(), "//bpf:%s needs a kernel symbol", e.kind)
			}
		case "fentry", "fexit", "tp_btf":
			p.Type = ebpf.Tracing
			p.AttachType = map[string]ebpf.AttachType{
				"fentry": ebpf.AttachTraceFEntry,
				"fexit":  ebpf.AttachTraceFExit,
				"tp_btf": ebpf.AttachTraceRawTp,
			}[e.kind]
			if e.attach == "" {
				c.errorf(e.decl.Pos(), "//bpf:%s needs the name of a kernel function or tracepoint, for example //bpf:fentry do_sys_openat2", e.kind)
			}
		case "lsm":
			// A hook of the kernel's security framework. The program's
			// result is the hook's: 0 to allow, a negative errno to deny.
			p.Type = ebpf.LSM
			p.AttachType = ebpf.AttachLSMMac
			p.Attach = strings.TrimPrefix(p.Attach, "bpf_lsm_")
			if e.attach == "" {
				c.errorf(e.decl.Pos(), "//bpf:lsm needs the name of a security hook, for example //bpf:lsm file_open")
			}
		case "uprobe", "uretprobe":
			// //bpf:uprobe [path:]symbol
			p.Type = ebpf.Kprobe
			if e.attach == "" {
				c.errorf(e.decl.Pos(), "//bpf:%s needs a symbol, optionally with the executable: //bpf:%s /bin/bash:readline", e.kind, e.kind)
			}
		case "perf_event":
			p.Type = ebpf.PerfEvent
		case "tc":
			p.Type = ebpf.SchedCLS
			switch e.attach {
			case "ingress":
				p.AttachType = ebpf.AttachTCXIngress
			case "egress":
				p.AttachType = ebpf.AttachTCXEgress
			default:
				c.errorf(e.decl.Pos(), "//bpf:tc needs a direction: //bpf:tc ingress or //bpf:tc egress")
			}
		case "cgroup_skb":
			p.Type = ebpf.CGroupSKB
			switch e.attach {
			case "ingress":
				p.AttachType = ebpf.AttachCGroupInetIngress
			case "egress":
				p.AttachType = ebpf.AttachCGroupInetEgress
			default:
				c.errorf(e.decl.Pos(), "//bpf:cgroup_skb needs a direction: //bpf:cgroup_skb ingress or //bpf:cgroup_skb egress")
			}
		case "cgroup_sock_addr":
			p.Type = ebpf.CGroupSockAddr
			at, ok := sockAddrHooks[e.attach]
			if !ok {
				c.errorf(e.decl.Pos(), "//bpf:cgroup_sock_addr needs a hook: connect4, connect6, bind4, bind6, sendmsg4, sendmsg6, recvmsg4, recvmsg6, getpeername4, getpeername6, getsockname4 or getsockname6")
			}
			p.AttachType = at
		default:
			if d, ok := directive(e.kind); ok {
				c.errorf(e.decl.Pos(), "//bpf:%s goes above a %s, not above a function", d.Name, d.On)
				continue
			}
			c.errorf(e.decl.Pos(), "unknown directive //bpf:%s%s; go2bpf -directives lists the ones there are", e.kind, didYouMean(e.kind, "program", "function"))
			continue
		}
		c.checkContext(e.decl, e.kind)
		if e.decl.Recv != nil {
			c.errorf(e.decl.Pos(), "a BPF program must be a plain function, not a method")
			continue
		}
		fn := c.spkg.Func(p.Name)
		if fn == nil || len(fn.Blocks) == 0 {
			c.errorf(e.decl.Pos(), "no body for %s", p.Name)
			continue
		}
		if len(fn.Params) != 1 || !isPointer(fn.Params[0].Type()) {
			c.errorf(e.decl.Pos(), "a BPF program takes exactly one parameter, the context pointer")
			continue
		}
		c.compileProgram(fn, p)
		res.Progs = append(res.Progs, p)
	}
	c.checkProgSlots(res)
	for _, p := range res.Progs {
		if p.Type != ebpf.SkMsg {
			continue
		}
		ok := false
		for _, m := range res.Maps {
			ok = ok || m.Name == p.Attach && (m.Type == ebpf.SockHash || m.Type == ebpf.SockMap)
		}
		if !ok && p.Attach != "" {
			c.errorf(token.NoPos, "//bpf:sk_msg %s: %s is not a map of sockets (a package-level map[K]*bpf.Sock)", p.Attach, p.Attach)
		}
	}
	if len(entries) == 0 {
		msg := fmt.Sprintf("%s: no function has a //bpf: directive", pkg.PkgPath)
		if hints := c.untagged(pkg.Syntax); len(hints) > 0 {
			msg += ": " + strings.Join(hints, "; ")
		} else {
			msg += fmt.Sprintf(" (is the file tagged //go:build %s? go2bpf -directives lists the directives)", Tag)
		}
		c.errorf(token.NoPos, "%s", msg)
	}

	if c.timers != nil {
		res.Maps = append(res.Maps, c.timers)
	}
	sort.Slice(res.Maps, func(i, j int) bool { return res.Maps[i].Pos < res.Maps[j].Pos })
	res.Globals, res.DataInit, res.RoData = c.globalsL, c.data, c.rodata
	res.kernel, res.kfuncs = map[string]*types.Struct{}, map[string]*types.Signature{}
	for obj, name := range c.kernel {
		if st, ok := obj.Type().Underlying().(*types.Struct); ok {
			res.kernel[name] = st
		}
	}
	for fn, name := range c.kfuncs {
		res.kfuncs[name] = fn.Signature
	}
	for _, m := range res.Maps {
		if m.Name == DataMap && len(c.data) > 0 {
			c.errorf(m.Pos, "the name %s is reserved for the package-level variables", DataMap)
		}
		if m.Value != nil && hasMutex(m.Value) && m.Object == "" && m.Type != ebpf.Hash && m.Type != ebpf.Array {
			c.errorf(m.Pos, "map %s: a value with a sync.Mutex needs a plain map or a //bpf:array one; the kernel has no lock in a per-CPU, LRU or other kind of map", m.Name)
		}
		if m.Key != nil && hasMutex(m.Key) {
			c.errorf(m.Pos, "map %s: a sync.Mutex cannot be part of a key", m.Name)
		}
		if m.Name == RoDataMap && len(c.rodata) > 0 {
			c.errorf(m.Pos, "the name %s is reserved for the formats of bpf.Sprintf", RoDataMap)
		}
	}
	if len(c.errs) > 0 {
		return nil, errors.Join(c.errs...)
	}
	// The result keeps the package, for its types and the positions in
	// it. The libraries came with their source, the standard library's
	// among them, which is a great deal of syntax and what the type
	// checker knows of it: nothing needs that once the code is made, and
	// whoever keeps the result should not keep that.
	for i, p := range pkgs {
		if i != main {
			p.Syntax, p.TypesInfo = nil, nil
		}
	}
	mainPkg, pkgLabels = nil, nil // and with them the whole program in SSA
	return res, nil
}

// directives returns the //bpf: lines of a doc comment, without the prefix.
func directives(doc *ast.CommentGroup) []string {
	if doc == nil {
		return nil
	}
	var out []string
	for _, cm := range doc.List {
		if rest, ok := strings.CutPrefix(cm.Text, "//bpf:"); ok {
			out = append(out, strings.TrimSpace(rest))
		}
	}
	return out
}

// libraryVars records how the package-level variables of a library start
// out. The variables themselves are laid out when they are used (global).
func (c *compiler) libraryVars(p *packages.Package) {
	if c.initInfo == nil {
		c.initInfo = map[*types.Var]*types.Info{}
	}
	for _, file := range p.Syntax {
		for _, decl := range file.Decls {
			d, ok := decl.(*ast.GenDecl)
			if !ok || d.Tok != token.VAR {
				continue
			}
			for _, spec := range d.Specs {
				vs := spec.(*ast.ValueSpec)
				if len(vs.Values) != len(vs.Names) {
					continue
				}
				for i, name := range vs.Names {
					if obj, _ := p.TypesInfo.Defs[name].(*types.Var); obj != nil {
						c.inits[obj] = vs.Values[i]
						c.initInfo[obj] = p.TypesInfo
					}
				}
			}
		}
	}
}

// collectVars records package-level map and channel variables.
func (c *compiler) collectVars(d *ast.GenDecl, res *Result) {
	for _, spec := range d.Specs {
		vs := spec.(*ast.ValueSpec)
		dirs := append(directives(d.Doc), directives(vs.Doc)...)
		for i, name := range vs.Names {
			obj, _ := c.pkg.TypesInfo.Defs[name].(*types.Var)
			if obj == nil {
				continue
			}
			var capacity int64 = -1
			if i < len(vs.Values) {
				capacity = c.makeCap(vs.Values[i])
				if len(vs.Values) == len(vs.Names) {
					c.inits[obj] = vs.Values[i]
				}
			}
			switch t := obj.Type().Underlying().(type) {
			case *types.Map:
				m := &Map{Name: obj.Name(), Type: ebpf.Hash, Key: t.Key(), Value: t.Elem(), MaxEntries: 1024, Pos: name.Pos()}
				lru, array, lpm, bloom := false, false, false, false
				for _, dir := range dirs {
					switch dir {
					case "lru":
						lru = true
					case "percpu":
						m.PerCPU = true
					case "array":
						array = true
					case "lpm":
						lpm = true
					case "bloom":
						bloom = true
					default:
						if d, ok := directive(dir); ok {
							c.errorf(name.Pos(), "//bpf:%s goes above a %s, not above a map (which takes %s)", d.Name, d.On, directivesOn("map"))
						} else {
							c.errorf(name.Pos(), "unknown map directive //bpf:%s%s (want %s)", dir, didYouMean(dir, "map"), directivesOn("map"))
						}
					}
				}
				inner, nested := t.Elem().Underlying().(*types.Map)
				switch {
				case array && (lru || lpm), lpm && (lru || m.PerCPU), bloom && len(dirs) > 1, nested && (lru || lpm || bloom || m.PerCPU):
					c.errorf(name.Pos(), "map %s: these //bpf: directives cannot be combined", m.Name)
				case isSock(t.Elem()):
					// map[K]*bpf.Sock: sockets, by a key or, with
					// //bpf:array, by a number.
					m.Type = ebpf.SockHash
					if array {
						m.Type = ebpf.SockMap
						if b, ok := t.Key().Underlying().(*types.Basic); !ok || b.Info()&types.IsInteger == 0 || c.sizes.Sizeof(t.Key()) != 4 {
							c.errorf(name.Pos(), "map %s: a //bpf:array map is indexed by uint32", m.Name)
						}
					}
					if lru || lpm || bloom || m.PerCPU {
						c.errorf(name.Pos(), "map %s: a map of sockets takes no //bpf: directive but array", m.Name)
					}
				case bloom:
					c.bloomMap(m, t)
				case nested:
					c.mapOfMaps(m, inner, array)
				case array:
					// A fixed number of slots indexed 0..n-1, all present
					// from the start.
					m.Type = ebpf.Array
					if m.PerCPU {
						m.Type = ebpf.PerCPUArray
					}
					if b, ok := t.Key().Underlying().(*types.Basic); !ok || b.Info()&types.IsInteger == 0 || c.sizes.Sizeof(t.Key()) != 4 {
						c.errorf(name.Pos(), "map %s: a //bpf:array map is indexed by uint32", m.Name)
					}
				case lpm:
					// Longest prefix match. The key starts with the prefix
					// length in bits, followed by the data to match.
					m.Type = ebpf.LPMTrie
					m.Flags = 1 // BPF_F_NO_PREALLOC, which the kernel requires here
					st, ok := t.Key().Underlying().(*types.Struct)
					if ok && st.NumFields() >= 2 {
						b, isBasic := st.Field(0).Type().Underlying().(*types.Basic)
						ok = isBasic && b.Kind() == types.Uint32
					}
					if !ok {
						c.errorf(name.Pos(), "map %s: the key of a //bpf:lpm map is a struct that starts with a uint32 prefix length, followed by the data", m.Name)
					}
				case lru && m.PerCPU:
					m.Type = ebpf.LRUCPUHash
				case lru:
					m.Type = ebpf.LRUHash
				case m.PerCPU:
					m.Type = ebpf.PerCPUHash
				}
				if p, ok := t.Elem().Underlying().(*types.Pointer); ok {
					m.Value, m.ValuePtr = p.Elem(), true
				}
				if p, ok := t.Key().Underlying().(*types.Pointer); ok {
					c.storageMap(m, p.Elem(), len(dirs) > 0)
				} else if !c.plain(m.Key) {
					c.errorf(name.Pos(), "map %s: key type %s must be made of integers, bools, arrays and structs only", m.Name, m.Key)
				}
				if m.Inner == nil && !c.plain(m.Value) {
					c.errorf(name.Pos(), "map %s: value type %s must be made of integers, bools, arrays and structs only (or a pointer to such a struct)", m.Name, t.Elem())
				}
				m.KeySize = uint32(c.sizes.Sizeof(m.Key))
				m.ValueSize = uint32(c.sizes.Sizeof(m.Value))
				if capacity > 0 {
					m.MaxEntries = uint32(capacity)
				}
				switch {
				case m.Type == ebpf.BloomFilter:
					// What the program sees as the key is the value to
					// the kernel, and there is no key.
					m.KeySize, m.ValueSize = 0, m.KeySize
				case m.Inner != nil:
					m.ValueSize = 4 // the inner map, as a file descriptor
				case m.Type == ebpf.SockHash || m.Type == ebpf.SockMap:
					m.ValueSize, m.ValuePtr = 4, false // the socket, as a file descriptor
				}
				if m.Object != "" {
					// From userland the key is a file descriptor. There
					// is no limit on the number of entries: a size given
					// with make is for running as plain Go.
					m.KeySize, m.MaxEntries = 4, 0
				}
				c.maps[obj] = m
				res.Maps = append(res.Maps, m)
			case *types.Chan:
				m := &Map{Name: obj.Name(), Type: ebpf.RingBuf, Value: t.Elem(), Pos: name.Pos()}
				m.ValueSize = uint32(c.sizes.Sizeof(m.Value))
				if !c.plain(m.Value) {
					c.errorf(name.Pos(), "channel %s: element type %s must be made of integers, bools, arrays and structs only", m.Name, m.Value)
				}
				if capacity <= 0 {
					capacity = 1024
				}
				for _, dir := range dirs {
					switch dir {
					case "queue":
						m.Type = ebpf.Queue
					case "stack":
						m.Type = ebpf.Stack
					default:
						c.errorf(name.Pos(), "unknown channel directive //bpf:%s%s (want %s)", dir, didYouMean(dir, "channel"), directivesOn("channel"))
					}
				}
				if m.Type != ebpf.RingBuf {
					if len(dirs) > 1 {
						c.errorf(name.Pos(), "channel %s: these //bpf: directives cannot be combined", m.Name)
					}
					if m.ValueSize == 0 {
						c.errorf(name.Pos(), "channel %s: a queue of values without a size", m.Name)
					}
					m.MaxEntries = uint32(capacity)
					c.maps[obj] = m
					res.Maps = append(res.Maps, m)
					continue
				}
				// A ring buffer is sized in bytes: a power of two and a
				// multiple of the page size. Each record carries an 8 byte
				// header and is padded to 8 bytes.
				rec := (c.sizes.Sizeof(m.Value)+7)&^7 + 8
				size := uint32(4096)
				for int64(size) < capacity*rec {
					size <<= 1
				}
				m.MaxEntries = size
				c.maps[obj] = m
				res.Maps = append(res.Maps, m)
			default:
				if m := c.specialMap(obj, name, capacity, vs, i); m != nil {
					if len(dirs) > 0 {
						c.errorf(name.Pos(), "%s: this kind of variable takes no //bpf: directive", m.Name)
					}
					c.maps[obj] = m
					res.Maps = append(res.Maps, m)
					continue
				}
				// var stacks = bpf.NewStackMap(n)
				n, ok := obj.Type().(*types.Named)
				if !ok || n.Obj().Pkg() == nil || n.Obj().Pkg().Path() != BPFPkg || n.Obj().Name() != "StackMap" {
					continue
				}
				m := &Map{Name: obj.Name(), Type: ebpf.StackTrace, KeySize: 4, ValueSize: 127 * 8, MaxEntries: 1024, Pos: name.Pos()}
				if capacity > 0 {
					m.MaxEntries = uint32(capacity)
				}
				c.maps[obj] = m
				res.Maps = append(res.Maps, m)
			}
		}
	}
}

// storageTypes are the kernel objects that can carry data of a BPF program,
// and the map type that does it for each.
var storageTypes = map[string]ebpf.MapType{
	"task_struct": ebpf.TaskStorage,
	"inode":       ebpf.InodeStorage,
	"sock":        ebpf.SkStorage,
	"cgroup":      ebpf.CgroupStorage,
}

// storageMap makes m, a map with pointers to elem as its keys, a per-object
// map: its values are kept by the kernel with the objects themselves, and
// go when the object goes.
func (c *compiler) storageMap(m *Map, elem types.Type, directives bool) {
	name, ok := c.kernelStruct(elem)
	if !ok {
		c.errorf(m.Pos, "map %s: a pointer as key must point to a //bpf:kernel struct of an object that can carry data: task_struct, inode, sock or cgroup", m.Name)
		return
	}
	t, ok := storageTypes[name]
	if !ok {
		c.errorf(m.Pos, "map %s: the kernel cannot keep data with a %s, only with a task_struct, an inode, a sock or a cgroup", m.Name, name)
		return
	}
	if directives {
		c.errorf(m.Pos, "map %s: a map keyed by a kernel object has a kind of its own; remove the //bpf: directive", m.Name)
	}
	m.Type, m.Object = t, name
	m.Flags = 1 // BPF_F_NO_PREALLOC, which the kernel requires here
}

// makeCap returns n for an initialiser of the form make(T, n), or -1.
func (c *compiler) makeCap(e ast.Expr) int64 {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return -1
	}
	size := 1 // make(T, n)
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "NewStackMap" {
		size = 0 // bpf.NewStackMap(n)
	} else if id, ok := call.Fun.(*ast.Ident); !ok || id.Name != "make" {
		return -1
	}
	if len(call.Args) != size+1 {
		return -1
	}
	tv, ok := c.pkg.TypesInfo.Types[call.Args[size]]
	if !ok || tv.Value == nil {
		c.errorf(call.Args[size].Pos(), "the size must be a constant")
		return -1
	}
	c2 := ssa.NewConst(tv.Value, types.Typ[types.Int64])
	return c2.Int64()
}

// plain reports whether t has a fixed layout without pointers.
func (c *compiler) plain(t types.Type) bool {
	if isNetip(t) {
		return true
	}
	switch u := t.Underlying().(type) {
	case *types.Basic:
		return u.Info()&(types.IsInteger|types.IsBoolean) != 0
	case *types.Array:
		return c.plain(u.Elem())
	case *types.Struct:
		for field := range u.Fields() {
			if !c.plain(field.Type()) {
				return false
			}
		}
		return true
	}
	return false
}

func isPointer(t types.Type) bool {
	_, ok := t.Underlying().(*types.Pointer)
	return ok
}

// UserVisible reports whether the file declaring pos is also compiled
// without the bpf tag, so userland code can refer to what it declares.
func (r *Result) userVisible(pos token.Pos) bool {
	for _, f := range r.pkg.Syntax {
		if f.FileStart <= pos && pos <= f.FileEnd {
			for _, cg := range f.Comments {
				if cg.Pos() > f.Package {
					break
				}
				for _, cm := range cg.List {
					if !constraint.IsGoBuild(cm.Text) {
						continue
					}
					expr, err := constraint.Parse(cm.Text)
					if err != nil {
						return true
					}
					return expr.Eval(func(tag string) bool { return tag != Tag })
				}
			}
			return true
		}
	}
	return true
}

// collectKernelTypes records struct types marked //bpf:kernel name.
func (c *compiler) collectKernelTypes(d *ast.GenDecl) {
	for _, spec := range d.Specs {
		ts := spec.(*ast.TypeSpec)
		for _, dir := range append(directives(d.Doc), directives(ts.Doc)...) {
			name, ok := strings.CutPrefix(dir, "kernel")
			if !ok {
				continue
			}
			name = strings.TrimSpace(name)
			obj, _ := c.pkg.TypesInfo.Defs[ts.Name].(*types.TypeName)
			if obj == nil {
				continue
			}
			if _, isStruct := obj.Type().Underlying().(*types.Struct); !isStruct || name == "" {
				c.errorf(ts.Pos(), "//bpf:kernel needs the kernel struct name and goes on a struct type, for example //bpf:kernel task_struct")
				continue
			}
			c.kernel[obj] = name
		}
	}
}

// kernelStruct reports whether t is a //bpf:kernel struct, and its kernel
// name.
func (c *compiler) kernelStruct(t types.Type) (string, bool) {
	if n, ok := t.(*types.Named); ok {
		name, ok := c.kernel[n.Obj()]
		return name, ok
	}
	return "", false
}

// global returns the storage of a package-level variable, laying it out in
// the data map on first use.
func (c *compiler) global(g *fgen, gl *ssa.Global) *Global {
	obj, _ := gl.Object().(*types.Var)
	if obj == nil || gl.Pkg != c.spkg && !c.libs[gl.Pkg] {
		g.errorf("package-level variable %s of another package is not available in BPF", gl.Name())
		return nil
	}
	if gv := c.globals[obj]; gv != nil {
		return gv
	}
	t := obj.Type()
	name, lib := obj.Name(), ""
	if gl.Pkg != c.spkg {
		// Of a library: a variable like the program's own, under the
		// name of its package.
		lib = gl.Pkg.Pkg.Name()
		name = lib + "." + name
		switch t.Underlying().(type) {
		case *types.Map, *types.Chan:
			g.errorf("package-level variable %s: maps and channels are declared in the package of the program, not in a library", name)
			return nil
		}
	}
	if isError(t) {
		g.errorf("package-level variable %s: an error variable is set to errors.New where it is declared, and nowhere else, in BPF", obj.Name())
		return nil
	}
	if !c.plain(t) {
		g.errorf("package-level variable %s: %s", obj.Name(), why(t))
		return nil
	}
	align, size := c.sizes.Alignof(t), c.sizes.Sizeof(t)
	for int64(len(c.data))%align != 0 {
		c.data = append(c.data, 0)
	}
	gv := &Global{Name: name, Type: t, Offset: int64(len(c.data)), Size: size, Pos: obj.Pos(), Lib: lib}
	c.data = append(c.data, make([]byte, size)...)
	if init := c.inits[obj]; init != nil {
		info := c.initInfo[obj]
		if info == nil {
			info = c.pkg.TypesInfo
		}
		c.initValue(name, init, t, c.data[gv.Offset:gv.Offset+size], info)
	}
	c.globals[obj] = gv
	c.globalsL = append(c.globalsL, gv)
	return gv
}

// initValue writes the initial value of a package-level variable into dst,
// its place in the data map. The initialiser must be built from constants:
// a constant expression, or an array or struct literal of such values,
// nested as deep as needed. That covers lookup tables and configuration.
func (c *compiler) initValue(name string, e ast.Expr, t types.Type, dst []byte, info *types.Info) {
	e = ast.Unparen(e)
	if tv, ok := info.Types[e]; ok && tv.Value != nil {
		var n uint64
		switch tv.Value.Kind() {
		case constant.Bool:
			if constant.BoolVal(tv.Value) {
				n = 1
			}
		case constant.Int:
			if u, ok := constant.Uint64Val(tv.Value); ok {
				n = u
			} else if i, ok := constant.Int64Val(tv.Value); ok {
				n = uint64(i)
			}
		default:
			c.errorf(e.Pos(), "package-level variable %s: %s", name, why(t))
			return
		}
		for i := 0; i < len(dst) && i < 8; i++ {
			dst[i] = byte(n >> (8 * i))
		}
		return
	}
	lit, ok := e.(*ast.CompositeLit)
	if !ok {
		c.errorf(e.Pos(), "the initial value of package-level variable %s must be built from constants in BPF", name)
		return
	}
	switch u := t.Underlying().(type) {
	case *types.Array:
		es := c.sizes.Sizeof(u.Elem())
		next := int64(0)
		for _, el := range lit.Elts {
			if kv, ok := el.(*ast.KeyValueExpr); ok {
				tv := info.Types[kv.Key]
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
			if next < 0 || next >= u.Len() {
				return // the type checker has reported it
			}
			c.initValue(name, el, u.Elem(), dst[next*es:(next+1)*es], info)
			next++
		}
	case *types.Struct:
		fields := make([]*types.Var, u.NumFields())
		for i := range fields {
			fields[i] = u.Field(i)
		}
		offsets := c.sizes.Offsetsof(fields)
		for i, el := range lit.Elts {
			if kv, ok := el.(*ast.KeyValueExpr); ok {
				key, _ := kv.Key.(*ast.Ident)
				i = -1
				for j, f := range fields {
					if key != nil && f.Name() == key.Name {
						i = j
					}
				}
				el = kv.Value
			}
			if i < 0 || i >= len(fields) {
				return
			}
			ft := fields[i].Type()
			c.initValue(name, el, ft, dst[offsets[i]:offsets[i]+c.sizes.Sizeof(ft)], info)
		}
	default:
		c.errorf(e.Pos(), "the initial value of package-level variable %s must be built from constants in BPF", name)
	}
}

// compileProgram compiles entry and every function it calls into one
// instruction stream.
func (c *compiler) compileProgram(entry *ssa.Function, p *Program) {
	c.btfProg = p.Type == ebpf.Tracing || p.Type == ebpf.LSM
	// What the program returns where Go would panic. A security hook that
	// cannot finish its check must not let the operation through.
	c.panicResult = 0
	if p.Type == ebpf.LSM {
		c.panicResult = int64(bpf.EPERM)
	}
	// Range loops become the kernel's iterator, which is a kernel
	// function, in the program types that every kernel with the iterator
	// lets call one. For the others that came later.
	switch p.Type {
	case ebpf.XDP, ebpf.SchedCLS, ebpf.CGroupSKB, ebpf.Tracing, ebpf.LSM:
		c.iterLoops = true
	default:
		c.iterLoops = false
	}
	c.loops = map[*ssa.Function][]*rangeLoop{}
	c.panicky = map[*ssa.Function]bool{}
	c.progTimers, c.progName = nil, funcName(entry)
	c.progType, c.attachType, c.sleepable = p.Type, p.AttachType, p.Sleepable
	c.ctxType, c.ctxName = nil, ctxNames[p.Type]
	if len(entry.Params) > 0 {
		c.ctxType = entry.Params[0].Type()
	}
	e := &emitter{alias: map[string]string{}}
	// A function is compiled once for every combination of slice kinds it
	// is called with; see slices.go.
	queue := []target{{entry, ""}}
	seen := map[target]bool{queue[0]: true}
	for len(queue) > 0 {
		f := queue[0]
		queue = queue[1:]
		g := newFgen(c, e, f.fn, f.pk, f.fn == entry)
		g.run()
		for _, callee := range g.callees {
			if !seen[callee] {
				seen[callee] = true
				queue = append(queue, callee)
			}
		}
	}
	c.timerSetup(e, funcName(entry), entry.Pos())
	p.Insns, p.Relos, p.Funcs = e.finish(), e.relos, e.funcs

	// One line record wherever the source line changes, and one at the
	// start of every function, which the kernel requires.
	starts := map[int]bool{}
	for _, f := range e.funcs {
		starts[f.Insn] = true
	}
	last := ""
	for i, pos := range e.pos {
		if !pos.IsValid() {
			if starts[i] {
				p.Lines = append(p.Lines, rt.Line{Insn: i})
				last = ""
			}
			continue
		}
		at := c.fset.Position(pos)
		key := fmt.Sprintf("%s:%d", at.Filename, at.Line)
		if key == last && !starts[i] {
			continue
		}
		last = key
		p.Lines = append(p.Lines, rt.Line{
			Insn: i,
			File: filepath.Base(at.Filename),
			Line: at.Line,
			Text: c.sourceLine(at.Filename, at.Line),
		})
	}
}

// sourceLine returns the text of a source line, without indentation.
func (c *compiler) sourceLine(file string, line int) string {
	lines, ok := c.sources[file]
	if !ok {
		data, _ := os.ReadFile(file)
		lines = strings.Split(string(data), "\n")
		c.sources[file] = lines
	}
	if line < 1 || line > len(lines) {
		return ""
	}
	return strings.TrimSpace(lines[line-1])
}
