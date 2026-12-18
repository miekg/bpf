package rt

import (
	"fmt"
	"io"
	"iter"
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
