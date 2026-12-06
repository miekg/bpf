package rt

import (
	"github.com/cilium/ebpf"
)

// StackMap is the userland view of a kernel-side bpf.StackMap.
type StackMap struct {
	m *ebpf.Map
}

// NewStackMap wraps m.
func NewStackMap(m *ebpf.Map) *StackMap { return &StackMap{m: m} }

// Raw returns the underlying cilium/ebpf map.
func (s *StackMap) Raw() *ebpf.Map { return s.m }

// Lookup returns the return addresses of the stack trace with the given id,
// innermost frame first, and whether the id is known.
func (s *StackMap) Lookup(id int64) ([]uint64, bool) {
	if id < 0 {
		return nil, false
	}
	frames := make([]uint64, s.m.ValueSize()/8)
	if err := s.m.Lookup(uint32(id), frames); err != nil {
		return nil, false
	}
	for i, pc := range frames {
		if pc == 0 {
			return frames[:i], true
		}
	}
	return frames, true
}

// Delete forgets a stack trace, freeing its slot.
func (s *StackMap) Delete(id int64) error {
	return s.m.Delete(uint32(id))
}
