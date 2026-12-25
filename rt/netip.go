package rt

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"reflect"
	"sync"
	"unsafe"
)

// A netip.Addr is the one value that is not the same on both sides. Its
// last word is a pointer in Go, to what says whether the address is IPv4 or
// IPv6 and holds the zone. A kernel program has no such pointer: there the
// word is 0 for the Addr that is no address, 1 for IPv4 and 2 for IPv6 (see
// klib/netip). So wherever a value goes to the kernel or comes from it, the
// addresses in it are turned from the one into the other. A zone does not
// make it to the kernel.

const (
	kernelV4 = 1
	kernelV6 = 2
)

var (
	addrType    = reflect.TypeFor[netip.Addr]()
	addrOffsets sync.Map // reflect.Type to []uintptr
)

// addrsOf gives where the netip.Addrs are in a value of type T.
func addrsOf[T any]() []uintptr {
	t := reflect.TypeFor[T]()
	if offs, ok := addrOffsets.Load(t); ok {
		return offs.([]uintptr)
	}
	var offs []uintptr
	var walk func(t reflect.Type, base uintptr)
	walk = func(t reflect.Type, base uintptr) {
		switch {
		case t == addrType:
			offs = append(offs, base)
		case t.Kind() == reflect.Struct:
			for field := range t.Fields() {
				walk(field.Type, base+field.Offset)
			}
		case t.Kind() == reflect.Array:
			for i := range t.Len() {
				walk(t.Elem(), base+uintptr(i)*t.Elem().Size())
			}
		}
	}
	walk(t, 0)
	addrOffsets.Store(t, offs)
	return offs
}

// out gives the bytes of v as the kernel wants them: the memory of v
// itself, or a copy of it with the addresses turned.
func out[T any](v *T) []byte {
	offs := addrsOf[T]()
	if len(offs) == 0 {
		return bytesOf(v)
	}
	b := bytes.Clone(bytesOf(v))
	for _, off := range offs {
		a := (*netip.Addr)(unsafe.Add(unsafe.Pointer(v), off))
		tag := uint64(0)
		switch {
		case a.Is4():
			tag = kernelV4
		case a.Is6():
			tag = kernelV6
		}
		binary.NativeEndian.PutUint64(b[off+16:], tag)
	}
	return b
}

// in gives a place for the kernel to write a value of type T to, and what
// makes v of it afterwards: the memory of v and nothing, or a buffer and
// the turning of the addresses.
func in[T any](v *T) (buf []byte, done func()) {
	offs := addrsOf[T]()
	if len(offs) == 0 {
		return bytesOf(v), func() {}
	}
	buf = make([]byte, unsafe.Sizeof(*v))
	return buf, func() { fromKernel(buf, v, offs) }
}

// fromKernel makes v of the bytes b the kernel wrote.
func fromKernel[T any](b []byte, v *T, offs []uintptr) {
	if len(offs) == 0 {
		copy(bytesOf(v), b)
		return
	}
	// A copy as large as a T: b may be shorter, a record of a ring buffer
	// is as long as whoever wrote it made it, and what is missing is zero.
	full := make([]byte, unsafe.Sizeof(*v))
	copy(full, b)
	b = full
	type words struct{ hi, lo, tag uint64 }
	ws := make([]words, len(offs))
	for i, off := range offs {
		ws[i] = words{binary.NativeEndian.Uint64(b[off:]), binary.NativeEndian.Uint64(b[off+8:]), binary.NativeEndian.Uint64(b[off+16:])}
		clear(b[off : off+24]) // no number is ever written where Go has a pointer
	}
	var zero T
	*v = zero
	copy(bytesOf(v), b)
	for i, off := range offs {
		a := (*netip.Addr)(unsafe.Add(unsafe.Pointer(v), off))
		switch ws[i].tag {
		case kernelV4:
			var x [4]byte
			binary.BigEndian.PutUint32(x[:], uint32(ws[i].lo))
			*a = netip.AddrFrom4(x)
		case kernelV6:
			var x [16]byte
			binary.BigEndian.PutUint64(x[:8], ws[i].hi)
			binary.BigEndian.PutUint64(x[8:], ws[i].lo)
			*a = netip.AddrFrom16(x)
		}
	}
}
