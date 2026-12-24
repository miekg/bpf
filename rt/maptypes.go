package rt

import (
	"errors"
	"fmt"
	"unsafe"

	"github.com/cilium/ebpf"
)

// Queue is the userland end of a kernel-side channel marked //bpf:queue or //bpf:stack. Both sides can put
// values in and take them out. A queue hands them back oldest first, a stack newest first.
type Queue[T any] struct {
	m *ebpf.Map
}

// NewQueue wraps m, checking that T has the size the map was created with.
func NewQueue[T any](m *ebpf.Map) *Queue[T] {
	var v T
	if m != nil && uintptr(m.ValueSize()) != unsafe.Sizeof(v) {
		panic(fmt.Sprintf("rt: map %s has values of %d bytes, but %T is %d bytes", m, m.ValueSize(), v, unsafe.Sizeof(v)))
	}
	return &Queue[T]{m: m}
}

// Raw returns the underlying cilium/ebpf map.
func (q *Queue[T]) Raw() *ebpf.Map { return q.m }

// Push puts v in. It fails when the queue is full.
func (q *Queue[T]) Push(v T) error { return q.m.Put(nil, out(&v)) }

// Pop takes the next value out. ok is false when there is none.
func (q *Queue[T]) Pop() (v T, ok bool) {
	buf, done := in(&v)
	err := q.m.LookupAndDelete(nil, buf)
	done()
	return v, err == nil
}

// Peek returns the next value and leaves it in.
func (q *Queue[T]) Peek() (v T, ok bool) {
	buf, done := in(&v)
	err := q.m.Lookup(nil, buf)
	done()
	return v, err == nil
}

// Bloom is the userland view of a kernel-side set, a map[K]struct{} marked //bpf:bloom.
type Bloom[K any] struct {
	m *ebpf.Map
}

// NewBloom wraps m, checking that K has the size the filter was created with.
func NewBloom[K any](m *ebpf.Map) *Bloom[K] {
	var k K
	if m != nil && uintptr(m.ValueSize()) != unsafe.Sizeof(k) {
		panic(fmt.Sprintf("rt: bloom filter %s has values of %d bytes, but %T is %d bytes", m, m.ValueSize(), k, unsafe.Sizeof(k)))
	}
	return &Bloom[K]{m: m}
}

// Raw returns the underlying cilium/ebpf map.
func (b *Bloom[K]) Raw() *ebpf.Map { return b.m }

// Add puts k in the set.
func (b *Bloom[K]) Add(k K) error { return b.m.Put(nil, out(&k)) }

// Has reports whether k may be in the set. False is certain; true can be wrong.
func (b *Bloom[K]) Has(k K) bool { return b.m.Lookup(nil, out(&k)) == nil }

// MapOfMaps is the userland view of a kernel-side map[K]map[IK]IV. The kernel side reads and writes the
// maps in it; putting them there and taking them out is done from here.
type MapOfMaps[K, IK, IV any] struct {
	m     *ebpf.Map
	inner *ebpf.MapSpec
}

// NewMapOfMaps wraps m. inner describes the maps it holds.
func NewMapOfMaps[K, IK, IV any](m *ebpf.Map, inner *ebpf.MapSpec) *MapOfMaps[K, IK, IV] {
	var k K
	if m != nil && uintptr(m.KeySize()) != unsafe.Sizeof(k) {
		panic(fmt.Sprintf("rt: map %s has keys of %d bytes, but %T is %d bytes", m, m.KeySize(), k, unsafe.Sizeof(k)))
	}
	return &MapOfMaps[K, IK, IV]{m: m, inner: inner}
}

// Raw returns the underlying cilium/ebpf map.
func (m *MapOfMaps[K, IK, IV]) Raw() *ebpf.Map { return m.m }

// New makes a map for up to size entries and stores it for k, replacing what was there. The map lives as
// long as it is in here or the returned view is open; close that with Raw().Close() when done with it.
func (m *MapOfMaps[K, IK, IV]) New(k K, size int) (*Map[IK, IV], error) {
	spec := m.inner.Copy()
	if size > 0 {
		spec.MaxEntries = uint32(size)
	}
	in, err := ebpf.NewMap(spec)
	if err != nil {
		return nil, err
	}
	if err := m.m.Put(out(&k), in); err != nil {
		in.Close()
		return nil, err
	}
	return NewMap[IK, IV](in), nil
}

// Put stores an existing map for k.
func (m *MapOfMaps[K, IK, IV]) Put(k K, in *Map[IK, IV]) error {
	return m.m.Put(out(&k), in.Raw())
}

// Get returns the map stored for k. Close it with Raw().Close() when done with it.
func (m *MapOfMaps[K, IK, IV]) Get(k K) (*Map[IK, IV], bool) {
	var in *ebpf.Map
	if err := m.m.Lookup(out(&k), &in); err != nil {
		return nil, false
	}
	return NewMap[IK, IV](in), true
}

// Delete takes the map for k out. A missing key is not an error.
func (m *MapOfMaps[K, IK, IV]) Delete(k K) error {
	err := m.m.Delete(out(&k))
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

// ProgArray is the userland view of a kernel-side array of programs, which the kernel side calls into with
// a tail call.
type ProgArray struct {
	m *ebpf.Map
}

// NewProgArray wraps m.
func NewProgArray(m *ebpf.Map) *ProgArray { return &ProgArray{m: m} }

// Raw returns the underlying cilium/ebpf map.
func (a *ProgArray) Raw() *ebpf.Map { return a.m }

// Set puts p in a slot. The programs in one array must be of one type.
func (a *ProgArray) Set(slot uint32, p *ebpf.Program) error { return a.m.Put(slot, p) }

// Clear empties a slot: calling it then does what calling nil does. An empty slot is not an error.
func (a *ProgArray) Clear(slot uint32) error {
	err := a.m.Delete(slot)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}
