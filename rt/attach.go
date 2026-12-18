package rt

import (
	"errors"
	"fmt"
	"io"
	"iter"
	"os"
	"syscall"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// Conn is a socket that a program can be attached to: a *net.UDPConn, *net.IPConn, *net.TCPConn,
// *net.TCPListener, or anything else with a SyscallConn method.
type Conn = syscall.Conn

const soAttachBPF = 50 // SO_ATTACH_BPF

// AttachSocket attaches a socket filter program to a socket. From then on the socket only receives the
// packets, and as much of each, as the program keeps. The program stays attached until the socket is closed.
func AttachSocket(prog *ebpf.Program, socket Conn) error {
	raw, err := socket.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soAttachBPF, prog.FD())
	}); err != nil {
		return err
	}
	if serr != nil {
		return fmt.Errorf("attach to socket: %w", serr)
	}
	return nil
}

// iterReader reads the output of an iterator program and detaches the program when closed.
type iterReader struct {
	io.ReadCloser
	l *link.Iter
}

func (r *iterReader) Close() error {
	err := r.ReadCloser.Close()
	r.l.Close()
	return err
}

// OpenIter starts a run of an iterator program. Reading from the result runs the program over the objects of
// the kernel, one after the other, and yields what it writes.
func OpenIter(prog *ebpf.Program) (io.ReadCloser, error) {
	l, err := link.AttachIter(link.IterOptions{Program: prog})
	if err != nil {
		return nil, err
	}
	r, err := l.Open()
	if err != nil {
		l.Close()
		return nil, err
	}
	return &iterReader{r, l}, nil
}

// Records reads the values an iterator program wrote with bpf.SeqWrite, all of type T, from r. It stops at
// the end of the output or at the first error, which err then holds.
func Records[T any](r io.Reader, err *error) iter.Seq[T] {
	return func(yield func(T) bool) {
		var v T
		buf := unsafe.Slice((*byte)(unsafe.Pointer(&v)), unsafe.Sizeof(v))
		for {
			if _, e := io.ReadFull(r, buf); e != nil {
				if e != io.EOF && err != nil {
					*err = e
				}
				return
			}
			if !yield(v) {
				return
			}
		}
	}
}

// SockMap is the userland view of a kernel-side map of sockets, a map[K]*bpf.Sock.
type SockMap[K any] struct {
	m *ebpf.Map
}

// NewSockMap wraps m, checking that K has the size the map was created with.
func NewSockMap[K any](m *ebpf.Map) *SockMap[K] {
	var k K
	if m != nil && uintptr(m.KeySize()) != unsafe.Sizeof(k) {
		panic(fmt.Sprintf("rt: map %s has keys of %d bytes, but %T is %d bytes", m, m.KeySize(), k, unsafe.Sizeof(k)))
	}
	return &SockMap[K]{m: m}
}

// Raw returns the underlying cilium/ebpf map.
func (s *SockMap[K]) Raw() *ebpf.Map { return s.m }

// Put stores a socket for k: a *net.TCPConn, *net.TCPListener, *net.UDPConn or anything else with a
// SyscallConn method. The map keeps the socket itself, not the descriptor.
func (s *SockMap[K]) Put(k K, socket Conn) error {
	raw, err := socket.SyscallConn()
	if err != nil {
		return err
	}
	var perr error
	if err := raw.Control(func(fd uintptr) {
		perr = s.m.Put(unsafe.Slice((*byte)(unsafe.Pointer(&k)), unsafe.Sizeof(k)), uint32(fd))
	}); err != nil {
		return err
	}
	return perr
}

// Delete takes the socket for k out. A missing key is not an error.
func (s *SockMap[K]) Delete(k K) error {
	err := s.m.Delete(unsafe.Slice((*byte)(unsafe.Pointer(&k)), unsafe.Sizeof(k)))
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

type mapAttachment struct {
	prog *ebpf.Program
	m    *ebpf.Map
	at   ebpf.AttachType
}

func (a *mapAttachment) Close() error {
	return link.RawDetachProgram(link.RawDetachProgramOptions{Target: a.m.FD(), Program: a.prog, Attach: a.at})
}

// AttachSockMap attaches a program to a map of sockets: an sk_msg program then sees what the sockets in the
// map send. Close what it returns to detach the program.
func AttachSockMap(prog *ebpf.Program, m *ebpf.Map, at ebpf.AttachType) (io.Closer, error) {
	if m == nil {
		return nil, errors.New("rt: no such map of sockets")
	}
	if err := link.RawAttachProgram(link.RawAttachProgramOptions{Target: m.FD(), Program: prog, Attach: at}); err != nil {
		return nil, err
	}
	return &mapAttachment{prog, m, at}, nil
}

// AttachNetNS attaches an sk_lookup program to the network namespace of this process.
func AttachNetNS(prog *ebpf.Program) (link.Link, error) {
	ns, err := os.Open("/proc/self/ns/net")
	if err != nil {
		return nil, err
	}
	defer ns.Close()
	return link.AttachNetNs(int(ns.Fd()), prog)
}
