package rt

import (
	"fmt"
	"reflect"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

const (
	mmapable   = 1 << 10 // BPF_F_MMAPABLE
	rdonlyProg = 1 << 7  // BPF_F_RDONLY_PROG
)

// DataVar describes one variable in the data map: where it is, and its type
// as BTF (see BTFOf), nil if that cannot be described.
type DataVar struct {
	Name   string
	Offset int64
	Type   btf.Type
}

// DataMapSpec describes the single-entry array map that holds a package's
// kernel-side variables. init is their initial memory image. With vars, the
// map's value is described to the kernel as a struct with one field per
// variable, so that tools such as bpftool show the variables by name.
func DataMapSpec(name string, init []byte, vars ...DataVar) *ebpf.MapSpec {
	spec := &ebpf.MapSpec{
		Name:       name,
		Type:       ebpf.Array,
		KeySize:    4,
		ValueSize:  uint32(len(init)),
		MaxEntries: 1,
		Flags:      mmapable,
		Contents:   []ebpf.MapKV{{Key: uint32(0), Value: append([]byte(nil), init...)}},
	}
	value := &btf.Struct{Name: btfName(name), Size: uint32(len(init))}
	end := int64(0)
	for _, v := range vars {
		if v.Type == nil || v.Offset < end {
			continue // not describable, or not in order: leave a gap
		}
		size, err := btf.Sizeof(v.Type)
		if err != nil || v.Offset+int64(size) > int64(len(init)) {
			continue
		}
		value.Members = append(value.Members, btf.Member{Name: btfName(v.Name), Type: v.Type, Offset: btf.Bits(8 * v.Offset)})
		end = v.Offset + int64(size)
	}
	if len(value.Members) > 0 {
		spec.Key, spec.Value = BTFOf[uint32](), value
	}
	return spec
}

// RoDataMapSpec describes the single-entry array map that holds what a
// program can read and nothing can change: it is frozen once its contents
// are in, which is what lets the kernel take a format out of it. The
// library freezes a map by its name, which has to start with ".rodata".
func RoDataMapSpec(name string, contents []byte) *ebpf.MapSpec {
	return &ebpf.MapSpec{
		Name:       name,
		Type:       ebpf.Array,
		KeySize:    4,
		ValueSize:  uint32(len(contents)),
		MaxEntries: 1,
		Flags:      rdonlyProg,
		Contents:   []ebpf.MapKV{{Key: uint32(0), Value: append([]byte(nil), contents...)}},
	}
}

// TimerMapSpec describes the array map that holds the timers of a package,
// n of them: one for each place time.AfterFunc is called. The kernel finds
// a timer by the type of the value, which is its own bpf_timer by name and
// size.
func TimerMapSpec(name string, n uint32) *ebpf.MapSpec {
	u64 := &btf.Int{Name: "uint64", Size: 8, Encoding: btf.Unsigned}
	timer := &btf.Struct{Name: "bpf_timer", Size: 16, Members: []btf.Member{
		{Name: "opaque", Type: &btf.Array{Type: u64, Index: &btf.Int{Name: "uint32", Size: 4, Encoding: btf.Unsigned}, Nelems: 2}},
	}}
	return &ebpf.MapSpec{
		Name:       name,
		Type:       ebpf.Array,
		KeySize:    4,
		ValueSize:  16,
		MaxEntries: n,
		Key:        BTFOf[uint32](),
		Value:      &btf.Struct{Name: btfName(name), Size: 16, Members: []btf.Member{{Name: "timer", Type: timer}}},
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
	buf, done := in(&x)
	if _, err := v.mm.ReadAt(buf, v.off); err != nil {
		panic(fmt.Sprintf("rt: reading a variable: %v", err))
	}
	done()
	return x
}

// Store sets the value.
func (v *Var[T]) Store(x T) {
	if _, err := v.mm.WriteAt(out(&x), v.off); err != nil {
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
		if t == addrType {
			// As a kernel program has it: see netip.go.
			word := &btf.Int{Name: "uint64", Size: 8, Encoding: btf.Unsigned}
			return &btf.Struct{Name: "netip_Addr", Size: 24, Members: []btf.Member{
				{Name: "hi", Type: word}, {Name: "lo", Type: word, Offset: 64}, {Name: "family", Type: word, Offset: 128},
			}}, true
		}
		if t == reflect.TypeFor[sync.Mutex]() {
			// The kernel's own lock, by its name and size: that is what
			// makes a sync.Mutex in a map value one. Go's is twice as
			// large; the other half is a gap in the struct it is in.
			return &btf.Struct{Name: "bpf_spin_lock", Size: 4, Members: []btf.Member{
				{Name: "val", Type: &btf.Int{Name: "uint32", Size: 4, Encoding: btf.Unsigned}},
			}}, true
		}
		st := &btf.Struct{Name: btfName(t.Name()), Size: size}
		for f := range t.Fields() {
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
