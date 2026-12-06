package rt

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

const mmapable = 1 << 10 // BPF_F_MMAPABLE

// DataMapSpec describes the single-entry array map that holds a package's
// kernel-side variables. init is their initial memory image.
func DataMapSpec(name string, init []byte) *ebpf.MapSpec {
	return &ebpf.MapSpec{
		Name:       name,
		Type:       ebpf.Array,
		KeySize:    4,
		ValueSize:  uint32(len(init)),
		MaxEntries: 1,
		Flags:      mmapable,
		Contents:   []ebpf.MapKV{{Key: uint32(0), Value: append([]byte(nil), init...)}},
	}
}

// Var is the userland view of a kernel-side package-level variable. Both
// sides share the same memory, so Load sees what the kernel last wrote and
// Store is visible to the kernel at once.
type Var[T any] struct {
	mm  *ebpf.Memory
	off int64
}

// NewVar returns the variable at byte offset off of the data map's memory.
func NewVar[T any](mm *ebpf.Memory, off int64) *Var[T] {
	return &Var[T]{mm: mm, off: off}
}

// Load returns the current value.
func (v *Var[T]) Load() T {
	var x T
	if _, err := v.mm.ReadAt(bytesOf(&x), v.off); err != nil {
		panic(fmt.Sprintf("rt: reading a variable: %v", err))
	}
	return x
}

// Store sets the value.
func (v *Var[T]) Store(x T) {
	if _, err := v.mm.WriteAt(bytesOf(&x), v.off); err != nil {
		panic(fmt.Sprintf("rt: writing a variable: %v", err))
	}
}

// BTFOf describes the Go type T as BTF, so that tools such as bpftool can
// show map keys and values field by field. It returns nil for types BTF
// cannot describe.
func BTFOf[T any]() btf.Type {
	var z T
	t, ok := btfOf(reflect.TypeOf(z))
	if !ok {
		return nil
	}
	return t
}

func btfName(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return r
		}
		return '_'
	}, s)
}

func btfOf(t reflect.Type) (btf.Type, bool) {
	size := uint32(t.Size())
	switch t.Kind() {
	case reflect.Bool:
		return &btf.Int{Name: "bool", Size: 1, Encoding: btf.Bool}, true
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return &btf.Int{Name: fmt.Sprintf("int%d", 8*size), Size: size, Encoding: btf.Signed}, true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return &btf.Int{Name: fmt.Sprintf("uint%d", 8*size), Size: size, Encoding: btf.Unsigned}, true
	case reflect.Array:
		elem, ok := btfOf(t.Elem())
		if !ok {
			return nil, false
		}
		return &btf.Array{
			Type:   elem,
			Index:  &btf.Int{Name: "uint32", Size: 4, Encoding: btf.Unsigned},
			Nelems: uint32(t.Len()),
		}, true
	case reflect.Struct:
		st := &btf.Struct{Name: btfName(t.Name()), Size: size}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			ft, ok := btfOf(f.Type)
			if !ok {
				return nil, false
			}
			st.Members = append(st.Members, btf.Member{
				Name:   btfName(f.Name),
				Type:   ft,
				Offset: btf.Bits(8 * f.Offset),
			})
		}
		return st, true
	}
	return nil, false
}
