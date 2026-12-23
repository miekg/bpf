package rt

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"github.com/cilium/ebpf"
)

// Storage is the userland view of a kernel-side map that is keyed by a kernel object, such as map[*Task]*V:
// the kernel keeps one V with each task, and frees it when the task goes.
//
// Userland has no pointers to kernel objects. It names an object by a file descriptor that refers to it:
//
//	a task     a pidfd of the process (see [Storage.Process])
//	an inode   an open file
//	a socket   the socket
//	a cgroup   the cgroup's directory, opened
//
// The kernel offers no way to list the objects that have a value.
type Storage[V any] struct {
	m *ebpf.Map
}

// NewStorage wraps m, checking that V has the size the map was created with.
func NewStorage[V any](m *ebpf.Map) *Storage[V] {
	var v V
	if m != nil && uintptr(m.ValueSize()) != unsafe.Sizeof(v) {
		panic(fmt.Sprintf("rt: map %s has value size %d, but %T is %d bytes", m, m.ValueSize(), v, unsafe.Sizeof(v)))
	}
	return &Storage[V]{m: m}
}

// Raw returns the underlying cilium/ebpf map.
func (s *Storage[V]) Raw() *ebpf.Map { return s.m }

// Get returns the value kept with the object that fd refers to.
func (s *Storage[V]) Get(fd int) (v V, ok bool) {
	key := int32(fd)
	buf, done := in(&v)
	err := s.m.Lookup(bytesOf(&key), buf)
	done()
	return v, err == nil
}

// Put stores v with the object that fd refers to.
func (s *Storage[V]) Put(fd int, v V) error {
	key := int32(fd)
	return s.m.Put(bytesOf(&key), out(&v))
}

// Delete removes the value kept with the object that fd refers to. An object without a value is not an error.
func (s *Storage[V]) Delete(fd int) error {
	key := int32(fd)
	err := s.m.Delete(bytesOf(&key))
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

// File returns the value kept with the object behind f: the inode of a file, a socket, a cgroup directory.
func (s *Storage[V]) File(f *os.File) (v V, ok bool) {
	return s.Get(int(f.Fd()))
}

// Process returns the value kept with the process pid, for a map keyed by tasks. To the kernel every thread is
// a task with a value of its own; this is the value of the thread that started the process.
func (s *Storage[V]) Process(pid int) (v V, ok bool) {
	fd, err := PidFD(pid)
	if err != nil {
		return v, false
	}
	defer syscall.Close(fd)
	return s.Get(fd)
}

// PidFD returns a file descriptor that refers to the process pid, to name it in a [Storage] of tasks. Close it
// with syscall.Close.
func PidFD(pid int) (int, error) {
	const pidfdOpen = 434 // the same number on every architecture
	fd, _, errno := syscall.Syscall(pidfdOpen, uintptr(pid), 0, 0)
	if errno != 0 {
		return -1, fmt.Errorf("pidfd_open %d: %w", pid, errno)
	}
	return int(fd), nil
}
