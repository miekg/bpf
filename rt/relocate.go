package rt

import (
	"errors"
	"fmt"
	"math"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// FieldRef names a field of a kernel struct. Size, when not zero, is the
// size the program assumes for the field.
type FieldRef struct {
	Struct string
	Member string
	Size   uint32
}

// Relo marks the instruction at index Insn as adding the offset of a kernel
// struct field (or of a chain of nested fields) to a pointer. The compiler
// leaves the offset out; Relocate fills it in.
type Relo struct {
	Insn   int
	Fields []FieldRef

	// Offset says that the instruction is a load through a pointer to the
	// struct, whose offset field takes the field offset. Otherwise the
	// instruction adds the field offset as its immediate.
	Offset bool

	// Kfunc, when set, makes this a different kind of relocation: the
	// instruction calls the kernel function of that name, which the
	// kernel wants identified by the number of its type information.
	Kfunc string
}

// Relocate resolves the kernel struct field offsets and the kernel
// functions used by a program against the BTF of the running kernel and
// patches them into insns. This is what lets one compiled program run on
// kernels with different struct layouts.
func Relocate(insns asm.Instructions, relos []Relo) error {
	if len(relos) == 0 {
		return nil
	}
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return fmt.Errorf("kernel structs and kernel functions need the kernel's type information (CONFIG_DEBUG_INFO_BTF): %w", err)
	}
	for _, r := range relos {
		if r.Insn < 0 || r.Insn >= len(insns) {
			return fmt.Errorf("relocation for instruction %d is out of range", r.Insn)
		}
		if r.Kfunc != "" {
			id, err := kfuncID(spec, r.Kfunc)
			if err != nil {
				return err
			}
			insns[r.Insn].Constant = int64(id)
			continue
		}
		var sum uint32
		for _, f := range r.Fields {
			off, err := fieldOffset(spec, f)
			if err != nil {
				return err
			}
			sum += off
		}
		if !r.Offset {
			insns[r.Insn].Constant += int64(sum)
			continue
		}
		off := int64(insns[r.Insn].Offset) + int64(sum)
		if off > math.MaxInt16 {
			return fmt.Errorf("kernel field %s.%s is at offset %d, too far for a load instruction",
				r.Fields[len(r.Fields)-1].Struct, r.Fields[len(r.Fields)-1].Member, off)
		}
		insns[r.Insn].Offset = int16(off)
	}
	return nil
}

// kfuncID finds a kernel function by name. Only functions built into the
// kernel are looked for, not those of modules.
func kfuncID(spec *btf.Spec, name string) (btf.TypeID, error) {
	var fn *btf.Func
	if err := spec.TypeByName(name, &fn); err != nil {
		if errors.Is(err, btf.ErrNotFound) {
			return 0, fmt.Errorf("this kernel has no function %s (a kernel module's functions cannot be called)", name)
		}
		return 0, fmt.Errorf("kernel function %s: %w", name, err)
	}
	id, err := spec.TypeID(fn)
	if err != nil {
		return 0, fmt.Errorf("kernel function %s: %w", name, err)
	}
	return id, nil
}

func members(t btf.Type) []btf.Member {
	switch t := btf.UnderlyingType(t).(type) {
	case *btf.Struct:
		return t.Members
	case *btf.Union:
		return t.Members
	}
	return nil
}

// find looks for a member by name, descending into anonymous structs and
// unions as C does.
func find(ms []btf.Member, name string) (btf.Member, uint32, bool) {
	for _, m := range ms {
		if m.Name == name {
			return m, m.Offset.Bytes(), true
		}
		if m.Name == "" {
			if inner, off, ok := find(members(m.Type), name); ok {
				return inner, m.Offset.Bytes() + off, true
			}
		}
	}
	return btf.Member{}, 0, false
}

func fieldOffset(spec *btf.Spec, f FieldRef) (uint32, error) {
	candidates, err := spec.AnyTypesByName(f.Struct)
	if errors.Is(err, btf.ErrNotFound) {
		return 0, fmt.Errorf("the kernel has no struct or union named %s", f.Struct)
	}
	if err != nil {
		return 0, fmt.Errorf("kernel struct %s: %w", f.Struct, err)
	}
	for _, t := range candidates {
		ms := members(t)
		if ms == nil {
			continue
		}
		m, off, ok := find(ms, f.Member)
		if !ok {
			return 0, fmt.Errorf("kernel struct %s has no field %s on this kernel", f.Struct, f.Member)
		}
		if m.BitfieldSize != 0 {
			return 0, fmt.Errorf("kernel field %s.%s is a bitfield, which is not supported", f.Struct, f.Member)
		}
		if f.Size != 0 {
			size, err := btf.Sizeof(m.Type)
			if err != nil {
				return 0, fmt.Errorf("kernel field %s.%s: %w", f.Struct, f.Member, err)
			}
			if uint32(size) != f.Size {
				return 0, fmt.Errorf("kernel field %s.%s is %d bytes on this kernel, but the Go field is %d bytes", f.Struct, f.Member, size, f.Size)
			}
		}
		return off, nil
	}
	return 0, fmt.Errorf("the kernel has no struct or union named %s", f.Struct)
}
