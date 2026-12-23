// Package rt (run-time) is the userland side of go2bpf: typed views of the maps and channels that a
// kernel-side package declares.
//
// It is used by the code go2bpf generates and builds on cilium/ebpf.
package rt

import (
	"errors"
	"fmt"
	"io"
	"iter"
	"os"
	"sync"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
)

// bytesOf returns the memory of v. Kernel programs compiled by go2bpf use Go's own struct layout, so keys and
// values are exchanged as raw memory.
func bytesOf[T any](v *T) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(v)), unsafe.Sizeof(*v))
}

// Map is the userland view of a kernel-side map[K]V (or map[K]*V).
type Map[K, V any] struct {
	m *ebpf.Map
}

// NewMap wraps m, checking that K and V have the sizes the map was created with.
func NewMap[K, V any](m *ebpf.Map) *Map[K, V] {
	var k K
	var v V
	if m != nil && (uintptr(m.KeySize()) != unsafe.Sizeof(k) || uintptr(m.ValueSize()) != unsafe.Sizeof(v)) {
		panic(fmt.Sprintf("rt: map %s has key/value sizes %d/%d, but %T/%T are %d/%d bytes",
			m, m.KeySize(), m.ValueSize(), k, v, unsafe.Sizeof(k), unsafe.Sizeof(v)))
	}
	return &Map[K, V]{m: m}
}

// Raw returns the underlying cilium/ebpf map.
func (m *Map[K, V]) Raw() *ebpf.Map { return m.m }

// Get returns the value stored for k, like v, ok := m[k].
func (m *Map[K, V]) Get(k K) (v V, ok bool) {
	buf, done := in(&v)
	err := m.m.Lookup(out(&k), buf)
	done()
	return v, err == nil
}

// Put stores v for k, like m[k] = v.
func (m *Map[K, V]) Put(k K, v V) error {
	return m.m.Put(out(&k), out(&v))
}

// Delete removes k, like delete(m, k). A missing key is not an error.
func (m *Map[K, V]) Delete(k K) error {
	err := m.m.Delete(out(&k))
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

// All iterates over the map, like for k, v := range m. Entries changed by the kernel during the iteration may
// be seen or missed.
func (m *Map[K, V]) All() iter.Seq2[K, V] {
	return func(yield func(K, V) bool) {
		var k K
		var v V
		kb, kdone := in(&k)
		vb, vdone := in(&v)
		it := m.m.Iterate()
		for it.Next(kb, vb) {
			kdone()
			vdone()
			if !yield(k, v) {
				return
			}
		}
	}
}

// Chan is the userland end of a kernel-side chan T. Events the kernel program sends arrive on C.
type Chan[T any] struct {
	C <-chan T

	rd   *ringbuf.Reader
	once sync.Once
	done chan struct{}
}

// NewChan starts reading the ring buffer m and delivering its records on C. C is closed after Close.
func NewChan[T any](m *ebpf.Map) (*Chan[T], error) {
	rd, err := ringbuf.NewReader(m)
	if err != nil {
		return nil, err
	}
	c := make(chan T, 256)
	ch := &Chan[T]{C: c, rd: rd, done: make(chan struct{})}
	go func() {
		defer close(c)
		var rec ringbuf.Record
		for {
			if err := rd.ReadInto(&rec); err != nil {
				return // closed
			}
			var v T
			if len(rec.RawSample) < len(bytesOf(&v)) {
				continue
			}
			fromKernel(rec.RawSample, &v, addrsOf[T]())
			select {
			case c <- v:
			case <-ch.done:
				return
			}
		}
	}()
	return ch, nil
}

// Close stops delivery and closes C.
func (c *Chan[T]) Close() error {
	var err error
	c.once.Do(func() {
		close(c.done)
		err = c.rd.Close()
	})
	return err
}

// Trace opens the kernel's trace pipe, where bpf.Printf and println write.
// Reading blocks until there is output; the pipe is shared by every BPF
// program on the machine.
func Trace() (io.ReadCloser, error) {
	var first error
	for _, path := range []string{"/sys/kernel/tracing/trace_pipe", "/sys/kernel/debug/tracing/trace_pipe"} {
		f, err := os.Open(path)
		if err == nil {
			return f, nil
		}
		if first == nil {
			first = err
		}
	}
	return nil, fmt.Errorf("cannot open the trace pipe (is tracefs mounted on /sys/kernel/tracing?): %w", first)
}
