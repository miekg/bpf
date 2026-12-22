package compiler

import (
	"go/types"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/tools/go/ssa"
)

// A map with a kernel object as its key (map[*task]*state) is a per-object
// map: the kernel keeps the value with the object, and frees it with the
// object. Such a map is not looked up with a key. A helper takes the object
// itself, and the verifier wants to know it for the kind of object it is.

// storageFns are the helpers that get and delete the value of an object,
// per map type.
var storageFns = map[ebpf.MapType][2]asm.BuiltinFunc{
	ebpf.TaskStorage:   {asm.FnTaskStorageGet, asm.FnTaskStorageDelete},
	ebpf.InodeStorage:  {asm.FnInodeStorageGet, asm.FnInodeStorageDelete},
	ebpf.SkStorage:     {asm.FnSkStorageGet, asm.FnSkStorageDelete},
	ebpf.CgroupStorage: {asm.FnCgrpStorageGet, asm.FnCgrpStorageDelete},
}

// objectKey checks that key is an object the verifier knows the type of.
func (g *fgen) objectKey(m *Map, key ssa.Value) bool {
	if g.typed(key) {
		return true
	}
	g.errorf("map %s: the key must be a %s the kernel handed to the program: bpf.Arg or bpf.CurrentTask in a fentry, fexit, tp_btf or lsm program, a pointer field of one of those, or the result of a kernel function", m.Name, m.Object)
	return false
}

// storageGet leaves in R0 the address of the value that the per-object map
// m keeps for the object key, or nil if it has none. With a value, that is
// stored first, as m[key] = value does.
func (g *fgen) storageGet(m *Map, key, value ssa.Value) {
	if !g.objectKey(m, key) {
		return
	}
	get := storageFns[m.Type][0]
	if value == nil {
		g.reg(key, asm.R2)
		g.mapPtr(m, asm.R1)
		g.emit(asm.Mov.Imm(asm.R3, 0))
		g.emit(asm.Mov.Imm(asm.R4, 0))
		g.emit(get.Call())
		return
	}
	obj, src := g.temp(8), g.temp(8)
	g.emit(asm.StoreMem(asm.R10, obj.off, g.use(key, asm.R1), asm.DWord))
	if m.ValuePtr {
		g.reg(value, asm.R3) // already a pointer to the struct
	} else {
		g.ptrTo(value, asm.R3)
	}
	g.emit(asm.StoreMem(asm.R10, src.off, asm.R3, asm.DWord))
	g.emit(asm.LoadMem(asm.R2, asm.R10, obj.off, asm.DWord))
	g.mapPtr(m, asm.R1)
	g.emit(asm.Mov.Imm(asm.R4, 1)) // BPF_LOCAL_STORAGE_GET_F_CREATE
	g.emit(get.Call())
	// The helper only uses the value for an object that had none. For one
	// that had, it is stored here.
	done := g.e.newLabel(g.name)
	g.emit(asm.JEq.Imm(asm.R0, 0, done))
	g.emit(asm.LoadMem(asm.R1, asm.R10, src.off, asm.DWord))
	g.copyMem(asm.R0, 0, asm.R1, 0, g.memSize(m.Value), 8)
	g.e.label(done)
}

// storageDelete compiles delete(m, key) for a per-object map.
func (g *fgen) storageDelete(m *Map, key ssa.Value) {
	if !g.objectKey(m, key) {
		return
	}
	g.reg(key, asm.R2)
	g.mapPtr(m, asm.R1)
	g.emit(storageFns[m.Type][1].Call())
}

// btfOf describes the Go type t as BTF, like rt.BTFOf does for the generated
// code. The kernel does not make a per-object map without it.
func btfOf(sizes types.Sizes, t types.Type) (btf.Type, bool) {
	size := uint32(sizes.Sizeof(t))
	switch u := t.Underlying().(type) {
	case *types.Basic:
		switch {
		case u.Info()&types.IsBoolean != 0:
			return &btf.Int{Name: "bool", Size: 1, Encoding: btf.Bool}, true
		case u.Info()&types.IsUnsigned != 0:
			return &btf.Int{Name: "uint" + itoa(8*size), Size: size, Encoding: btf.Unsigned}, true
		case u.Info()&types.IsInteger != 0:
			return &btf.Int{Name: "int" + itoa(8*size), Size: size, Encoding: btf.Signed}, true
		}
	case *types.Array:
		elem, ok := btfOf(sizes, u.Elem())
		if !ok {
			return nil, false
		}
		return &btf.Array{
			Type:   elem,
			Index:  &btf.Int{Name: "uint32", Size: 4, Encoding: btf.Unsigned},
			Nelems: uint32(u.Len()),
		}, true
	case *types.Struct:
		if isMutex(t) {
			return spinLock(), true
		}
		if isTimer(t) {
			return kernelTimer(), true
		}
		st := &btf.Struct{Size: size}
		if n, ok := t.(*types.Named); ok {
			st.Name = n.Obj().Name()
		}
		fields := make([]*types.Var, u.NumFields())
		for i := range fields {
			fields[i] = u.Field(i)
		}
		offsets := sizes.Offsetsof(fields)
		for i, f := range fields {
			ft, ok := btfOf(sizes, f.Type())
			if !ok {
				return nil, false
			}
			st.Members = append(st.Members, btf.Member{Name: f.Name(), Type: ft, Offset: btf.Bits(8 * offsets[i])})
		}
		return st, true
	}
	return nil, false
}

func itoa(n uint32) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return itoa(n/10) + string(rune('0'+n%10))
}
