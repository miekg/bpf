package compiler

import (
	"fmt"
	"go/types"
	"strconv"

	"github.com/cilium/ebpf/btf"

	"github.com/miekg/bpf/rt"
)

// What an object file says about the kernel: the structs whose fields the
// programs use, and the kernel functions they call.
//
// A loader finds a kernel struct by name and each field by name, so the
// local description only has to have the right names and the right kind of
// field: the offsets in it are made up, and they are what the instructions
// hold until the loader replaces them.

// coreStruct is the local description of a kernel struct, union or typedef
// of one.
type coreStruct struct {
	name    string
	members []coreMember
	union   bool
	alias   bool // a typedef of a struct without a name

	laid bool
	size uint32
	typ  btf.Type // what a relocation names
	body *btf.Struct
	ubod *btf.Union
}

type coreMember struct {
	name   string
	typ    btf.Type
	nested *coreStruct // the member is this struct itself, not a pointer to it
	off    uint32
}

// core collects the fields that the programs use, and lays the structs out.
func (w *elfWriter) core() error {
	for _, p := range w.r.Progs {
		for _, rl := range p.Relos {
			for i, f := range rl.Fields {
				var nested *coreStruct
				if i+1 < len(rl.Fields) {
					nested = w.coreStruct(rl.Fields[i+1].Struct)
				}
				w.coreMember(f, nested)
			}
		}
	}
	for _, s := range w.structs {
		w.layout(s)
	}
	return nil
}

func (w *elfWriter) coreStruct(name string) *coreStruct {
	if s := w.structs[name]; s != nil {
		return s
	}
	s := &coreStruct{name: name}
	if w.kernel != nil {
		if ts, err := w.kernel.AnyTypesByName(name); err == nil {
			for _, t := range ts {
				switch t.(type) {
				case *btf.Union:
					s.union = true
				case *btf.Typedef:
					s.alias = true
					_, s.union = btf.UnderlyingType(t).(*btf.Union)
				default:
					continue
				}
				break
			}
		}
	}
	w.structs[name] = s
	return s
}

func (w *elfWriter) coreMember(f rt.FieldRef, nested *coreStruct) {
	s := w.coreStruct(f.Struct)
	for _, m := range s.members {
		if m.name == f.Member {
			return
		}
	}
	m := coreMember{name: f.Member, nested: nested}
	if nested == nil {
		m.typ = w.fieldType(f)
	}
	s.members = append(s.members, m)
}

// fieldType finds out what kind of thing a field of a kernel struct is.
func (w *elfWriter) fieldType(f rt.FieldRef) btf.Type {
	if w.kernel != nil {
		if ts, err := w.kernel.AnyTypesByName(f.Struct); err == nil {
			for _, t := range ts {
				if m, _, ok := findMember(members(t), f.Member); ok {
					return w.reduce(m.Type, 0)
				}
			}
		}
	}
	if st := w.r.kernel[f.Struct]; st != nil {
		for i := range st.NumFields() {
			if memberName(st, i) == f.Member {
				return w.fromGo(st.Field(i).Type())
			}
		}
	}
	if f.Struct == "bpf_iter_meta" && f.Member == "seq" {
		return &btf.Pointer{Target: &btf.Void{}}
	}
	size := f.Size
	if size == 0 {
		size = 8
	}
	return &btf.Int{Name: "uint" + strconv.Itoa(int(8*size)), Size: size, Encoding: btf.Unsigned}
}

func findMember(ms []btf.Member, name string) (btf.Member, uint32, bool) {
	for _, m := range ms {
		if m.Name == name {
			return m, m.Offset.Bytes(), true
		}
		if m.Name == "" {
			if inner, off, ok := findMember(members(m.Type), name); ok {
				return inner, m.Offset.Bytes() + off, true
			}
		}
	}
	return btf.Member{}, 0, false
}

// reduce copies as much of a kernel type as a loader looks at when it
// matches a field or a parameter: what kind of type it is, and for a struct
// or enum its name.
func (w *elfWriter) reduce(t btf.Type, depth int) btf.Type {
	switch u := btf.UnderlyingType(t).(type) {
	case *btf.Int:
		return &btf.Int{Name: u.Name, Size: u.Size, Encoding: u.Encoding}
	case *btf.Enum:
		return &btf.Enum{Name: u.Name, Size: u.Size, Signed: u.Signed}
	case *btf.Float:
		return &btf.Float{Name: u.Name, Size: u.Size}
	case *btf.Pointer:
		if depth > 0 {
			return &btf.Pointer{Target: &btf.Void{}}
		}
		return &btf.Pointer{Target: w.pointee(u.Target)}
	case *btf.Array:
		return &btf.Array{Type: w.reduce(u.Type, depth), Index: btfIndex, Nelems: u.Nelems}
	case *btf.Struct:
		return &btf.Struct{Name: u.Name, Size: u.Size}
	case *btf.Union:
		return &btf.Union{Name: u.Name, Size: u.Size}
	}
	return &btf.Int{Name: "uint64", Size: 8, Encoding: btf.Unsigned}
}

// pointee is reduce for what a pointer points to, of which nothing but the
// kind and the name are looked at.
func (w *elfWriter) pointee(t btf.Type) btf.Type {
	switch u := btf.UnderlyingType(t).(type) {
	case *btf.Struct:
		return &btf.Struct{Name: u.Name}
	case *btf.Union:
		return &btf.Union{Name: u.Name}
	case *btf.Int, *btf.Enum, *btf.Float:
		return w.reduce(u, 1)
	case *btf.Pointer:
		return &btf.Pointer{Target: &btf.Void{}}
	}
	return &btf.Void{}
}

// fromGo is reduce for when there is only the Go declaration to go by.
func (w *elfWriter) fromGo(t types.Type) btf.Type {
	sizes := w.r.pkg.TypesSizes
	switch u := t.Underlying().(type) {
	case *types.Pointer:
		return &btf.Pointer{Target: w.goPointee(u.Elem())}
	case *types.Array:
		return &btf.Array{Type: w.fromGo(u.Elem()), Index: btfIndex, Nelems: uint32(u.Len())}
	case *types.Struct:
		return &btf.Struct{Name: w.kernelName(t), Size: uint32(sizes.Sizeof(t))}
	case *types.Basic:
		if u.Kind() == types.UnsafePointer {
			return &btf.Pointer{Target: &btf.Void{}}
		}
	}
	if bt, ok := btfOf(sizes, t); ok {
		return bt
	}
	return &btf.Int{Name: "uint64", Size: 8, Encoding: btf.Unsigned}
}

func (w *elfWriter) goPointee(t types.Type) btf.Type {
	switch u := t.Underlying().(type) {
	case *types.Struct:
		return &btf.Struct{Name: w.kernelName(t)}
	case *types.Basic:
		if u.Info()&(types.IsInteger|types.IsBoolean) != 0 {
			return w.fromGo(t)
		}
	}
	return &btf.Void{}
}

// kernelName is the name the kernel has for a Go struct type: the one of
// its //bpf:kernel directive, or else its own.
func (w *elfWriter) kernelName(t types.Type) string {
	n, ok := t.(*types.Named)
	if !ok {
		return ""
	}
	st, _ := n.Underlying().(*types.Struct)
	for name, k := range w.r.kernel {
		if k == st {
			return name
		}
	}
	return n.Obj().Name()
}

func sizeOf(t btf.Type) uint32 {
	n, err := btf.Sizeof(t)
	if err != nil || n <= 0 {
		return 8
	}
	return uint32(n)
}

// layout gives the members of s their made-up offsets and builds its type.
func (w *elfWriter) layout(s *coreStruct) {
	if s.laid {
		return
	}
	s.laid = true
	var ms []btf.Member
	for i := range s.members {
		m := &s.members[i]
		size := uint32(0)
		if m.nested != nil {
			w.layout(m.nested)
			m.typ, size = m.nested.typ, m.nested.size
		} else {
			size = sizeOf(m.typ)
		}
		if s.union {
			s.size = max(s.size, (size+7)&^7)
		} else {
			m.off = s.size
			s.size += (size + 7) &^ 7
		}
		ms = append(ms, btf.Member{Name: m.name, Type: m.typ, Offset: btf.Bits(8 * m.off)})
	}
	name := s.name
	if s.alias {
		name = ""
	}
	var body btf.Type
	if s.union {
		body = &btf.Union{Name: name, Size: s.size, Members: ms}
	} else {
		body = &btf.Struct{Name: name, Size: s.size, Members: ms}
	}
	s.typ = body
	if s.alias {
		s.typ = &btf.Typedef{Name: s.name, Type: body}
	}
}

// access describes a chain of fields to the loader. It returns the type the
// chain starts at, the path as the loader wants it ("0:2:1": the first
// such struct, its third member, that one's second), and the made-up offset
// the instruction is to hold. extra is what the instruction adds on top of
// the field, which a relocation can only express for an array: as an index.
func (w *elfWriter) access(fields []rt.FieldRef, extra int64) (btf.TypeID, string, uint32, error) {
	root := w.structs[fields[0].Struct]
	path, off := "0", uint32(0)
	var last btf.Type
	for _, f := range fields {
		s := w.structs[f.Struct]
		found := false
		for i, m := range s.members {
			if m.name == f.Member {
				path += ":" + strconv.Itoa(i)
				off += m.off
				last, found = m.typ, true
				break
			}
		}
		if !found {
			return 0, "", 0, fmt.Errorf("internal error: field %s.%s was not collected", f.Struct, f.Member)
		}
	}
	for extra != 0 {
		arr, ok := last.(*btf.Array)
		es := int64(0)
		if ok {
			es = int64(sizeOf(arr.Type))
		}
		if !ok || extra < 0 || extra/es >= int64(arr.Nelems) {
			f := fields[len(fields)-1]
			return 0, "", 0, fmt.Errorf("%d bytes into the kernel field %s.%s: an object file can only say that of an element of an array", extra, f.Struct, f.Member)
		}
		path += ":" + strconv.Itoa(int(extra/es))
		off += uint32(extra/es) * uint32(es)
		extra %= es
		last = arr.Type
	}
	id, err := w.b.Add(root.typ)
	return id, path, off, err
}

// iterNum are the kernel functions the compiler calls by itself, for range
// loops.
var iterNum = map[string]func(it btf.Type) *btf.FuncProto{
	"bpf_iter_num_new": func(it btf.Type) *btf.FuncProto {
		return &btf.FuncProto{Return: btfInt, Params: []btf.FuncParam{{Name: "it", Type: it}, {Name: "start", Type: btfInt}, {Name: "end", Type: btfInt}}}
	},
	"bpf_iter_num_next": func(it btf.Type) *btf.FuncProto {
		return &btf.FuncProto{Return: &btf.Pointer{Target: btfInt}, Params: []btf.FuncParam{{Name: "it", Type: it}}}
	},
	"bpf_iter_num_destroy": func(it btf.Type) *btf.FuncProto {
		return &btf.FuncProto{Return: &btf.Void{}, Params: []btf.FuncParam{{Name: "it", Type: it}}}
	},
}

// extern returns the undefined symbol that stands for a kernel function,
// with its type in the .ksyms section of the type information.
func (w *elfWriter) extern(name string) (*elfSym, error) {
	if sym := w.externs[name]; sym != nil {
		return sym, nil
	}
	var proto *btf.FuncProto
	var kfn *btf.Func
	if w.kernel != nil {
		_ = w.kernel.TypeByName(name, &kfn)
	}
	switch {
	case kfn != nil:
		kp := kfn.Type.(*btf.FuncProto)
		proto = &btf.FuncProto{Return: w.param(kp.Return)}
		for i, p := range kp.Params {
			proto.Params = append(proto.Params, btf.FuncParam{Name: "arg" + strconv.Itoa(i), Type: w.param(p.Type)})
		}
	case iterNum[name] != nil:
		proto = iterNum[name](&btf.Pointer{Target: &btf.Struct{Name: "bpf_iter_num"}})
	case w.r.kfuncs[name] != nil:
		sig := w.r.kfuncs[name]
		proto = &btf.FuncProto{Return: &btf.Void{}}
		if sig.Results().Len() > 0 {
			proto.Return = w.fromGo(sig.Results().At(0).Type())
		}
		for i := range sig.Params().Len() {
			proto.Params = append(proto.Params, btf.FuncParam{Name: "arg" + strconv.Itoa(i), Type: w.fromGo(sig.Params().At(i).Type())})
		}
	default:
		return nil, fmt.Errorf("internal error: nothing is known of the kernel function %s", name)
	}
	fn := &btf.Func{Name: name, Type: proto, Linkage: btf.ExternFunc}
	w.ksyms = append(w.ksyms, btf.VarSecinfo{Type: fn})
	sym := w.symbol(&elfSym{name: name, info: stbGlobal})
	w.externs[name] = sym
	return sym, nil
}

// param is reduce for a parameter or result of a kernel function.
func (w *elfWriter) param(t btf.Type) btf.Type {
	if _, void := btf.UnderlyingType(t).(*btf.Void); void {
		return &btf.Void{}
	}
	return w.reduce(t, 0)
}
