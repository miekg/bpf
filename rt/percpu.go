package rt

import (
	"errors"
	"fmt"
	"iter"
	"unsafe"

	"github.com/cilium/ebpf"
)

// PerCPUMap is the userland view of a kernel-side map marked //bpf:percpu.
//
// In the kernel every CPU has its own value for a key: a program reads and
// writes only the value of the CPU it runs on, so counters need neither
// atomics nor locks and never lose an update. Userland sees all of them, as
// a slice with one element per possible CPU.
type PerCPUMap[K, V any] struct {
	m    *ebpf.Map
	cpus int
}

// NewPerCPUMap wraps m, checking that K and V have the sizes the map was
// created with.
func NewPerCPUMap[K, V any](m *ebpf.Map) *PerCPUMap[K, V] {
	var k K
	var v V
	if m != nil && (uintptr(m.KeySize()) != unsafe.Sizeof(k) || uintptr(m.ValueSize()) != unsafe.Sizeof(v)) {
		panic(fmt.Sprintf("rt: map %s has key/value sizes %d/%d, but %T/%T are %d/%d bytes",
			m, m.KeySize(), m.ValueSize(), k, v, unsafe.Sizeof(k), unsafe.Sizeof(v)))
	}
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		panic(fmt.Sprintf("rt: cannot tell how many CPUs there are: %v", err))
	}
	return &PerCPUMap[K, V]{m: m, cpus: cpus}
}

// Raw returns the underlying cilium/ebpf map.
func (m *PerCPUMap[K, V]) Raw() *ebpf.Map { return m.m }

// CPUs returns the number of values per key.
func (m *PerCPUMap[K, V]) CPUs() int { return m.cpus }

func (m *PerCPUMap[K, V]) buffers() [][]byte {
	var v V
	raw := make([][]byte, m.cpus)
	for i := range raw {
		raw[i] = make([]byte, unsafe.Sizeof(v))
	}
	return raw
}

func decode[V any](raw [][]byte) []V {
	vals := make([]V, len(raw))
	for i := range raw {
		fromKernel(raw[i], &vals[i], addrsOf[V]())
	}
	return vals
}

// Get returns the values stored for k, one per CPU.
func (m *PerCPUMap[K, V]) Get(k K) (vals []V, ok bool) {
	raw := m.buffers()
	if err := m.m.Lookup(out(&k), raw); err != nil {
		return nil, false
	}
	return decode[V](raw), true
}

// Put stores vals for k, one per CPU. Missing trailing values are zero.
func (m *PerCPUMap[K, V]) Put(k K, vals []V) error {
	if len(vals) > m.cpus {
		return fmt.Errorf("rt: %d values for %d CPUs", len(vals), m.cpus)
	}
	raw := make([][]byte, len(vals))
	for i := range vals {
		raw[i] = out(&vals[i])
	}
	return m.m.Put(out(&k), raw)
}

// Delete removes k on all CPUs. A missing key is not an error.
func (m *PerCPUMap[K, V]) Delete(k K) error {
	err := m.m.Delete(out(&k))
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

// All iterates over the map; each key comes with its values, one per CPU.
func (m *PerCPUMap[K, V]) All() iter.Seq2[K, []V] {
	return func(yield func(K, []V) bool) {
		var k K
		raw := m.buffers()
		kb, kdone := in(&k)
		it := m.m.Iterate()
		for it.Next(kb, raw) {
			kdone()
			if !yield(k, decode[V](raw)) {
				return
			}
		}
	}
}

// Integer is any integer type.
type Integer interface {
	~int | ~int8 | ~int16 | ~int32 | ~int64 |
		~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64 | ~uintptr
}

// Sum adds up per-CPU values, which is how a per-CPU counter is read.
func Sum[V Integer](vals []V) V {
	var total V
	for _, v := range vals {
		total += v
	}
	return total
}
