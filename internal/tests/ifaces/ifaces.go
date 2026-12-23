// Package ifaces is about interfaces and about errors that can be told
// apart. The test runs Run in the kernel and as plain Go on random packets
// and compares.
package ifaces

import (
	"errors"
	"strconv"

	"github.com/miekg/bpf"
)

// A shape is one of three types: two structs, by their address, and a
// number.
type shape interface {
	area() uint32
	grow(by uint32)
}

type named interface {
	shape
	id() uint32
}

type rect struct{ w, h uint32 }
type square struct{ side uint32 }
type dot uint32

func (r *rect) area() uint32   { return r.w * r.h }
func (r *rect) grow(by uint32) { r.w += by; r.h += by }
func (r *rect) id() uint32     { return 1 }

func (s *square) area() uint32   { return s.side * s.side }
func (s *square) grow(by uint32) { s.side += by }

func (d dot) area() uint32   { return uint32(d) & 1 }
func (d dot) grow(by uint32) {}
func (d dot) id() uint32     { return 3 }

func total(a, b shape) uint32 { return a.area() + b.area() }

// What a function returns in an interface cannot be the address of a local
// variable of its caller: the kernel does not let a function leave a pointer
// to the stack in the frame of another. So the shapes that pick is given
// are package-level variables.
var (
	gr  rect
	gsq square
)

// pick gives one of two, chosen when the program runs.
func pick(first bool, a, b shape) shape {
	if first {
		return a
	}
	return b
}

func describe(s shape) uint32 {
	switch v := s.(type) {
	case nil:
		return 100
	case *rect:
		return 200 + v.w
	case *square:
		return 300 + v.side
	case named:
		return 400 + v.id()
	}
	return 500
}

var (
	errSmall = errors.New("too small")
	errOdd   = errors.New("odd")
)

func check(x uint32) (uint32, error) {
	switch {
	case x < 16:
		return 0, errSmall
	case x&1 != 0:
		return x, errOdd
	case x > 200:
		return x, errors.New("too large")
	}
	return x / 2, nil
}

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	p := ctx.Packet()
	if len(p) < 24 {
		return 1
	}
	r := rect{uint32(p[2]), uint32(p[3])}
	sq := square{uint32(p[4])}
	gr, gsq = r, sq
	sum := uint32(p[0]) << 24
	switch p[0] % 12 {
	case 0:
		var s shape = &r
		sum += s.area()
		s.grow(2)
		sum += r.w + s.area()
	case 1:
		sum += total(&r, &sq) + total(dot(p[5]), &sq)
	case 2:
		// Which one is only known when it runs.
		s := pick(p[1]&1 != 0, &gr, &gsq)
		s.grow(uint32(p[5]))
		sum += s.area() + gr.w + gsq.side
	case 3:
		s := pick(p[1]&1 != 0, &gsq, dot(p[5]))
		sum += describe(s) + describe(&r) + describe(nil)
	case 4:
		// Asking for a type, both ways.
		s := pick(p[1]&1 != 0, &gr, &gsq)
		if q, ok := s.(*square); ok {
			sum += q.side
		} else {
			sum += 7
		}
		sum += s.(*rect).h // a panic if it is the square
	case 5:
		// And for another interface.
		s := pick(p[1]&1 != 0, &gr, &gsq)
		if n, ok := s.(named); ok {
			sum += n.id() + n.area()
		}
		sum += s.(named).id() // a panic for the square
	case 6:
		var s shape
		if p[1]&1 != 0 {
			s = &r
		}
		if s == nil {
			sum += 9
		}
		sum += s.area() // a panic for nil
	case 7:
		a, b := pick(p[1]&1 != 0, &gr, &gsq), pick(p[1]&2 != 0, &gr, &gsq)
		if a == b {
			sum += 50
		}
		if a != shape(&gr) {
			sum += 5
		}
	case 8:
		// An interface in a struct, and any.
		type holder struct {
			s shape
			n uint32
		}
		h := holder{&sq, uint32(p[5])}
		h.s.grow(h.n)
		var x any = &r
		if q, ok := x.(*rect); ok {
			sum += q.w
		}
		_, isShape := x.(shape)
		_, isDot := x.(dot)
		if isShape && !isDot {
			sum += sq.side
		}
	case 9:
		// Errors that are told apart.
		v, err := check(uint32(p[5]))
		switch {
		case err == nil:
			sum += v
		case err == errSmall:
			sum += 1000
		case errors.Is(err, errOdd):
			sum += 2000 + v
		default:
			sum += 3000
		}
	case 10:
		// Not with numbers over 200: an errors.New that is called twice
		// gives two errors in Go, and the same one here.
		_, e1 := check(uint32(p[5] & 0x7f))
		_, e2 := check(uint32(p[6] & 0x7f))
		if e1 == e2 {
			sum += 1
		}
		if e1 != nil && errors.Is(e1, e2) {
			sum += 2
		}
	case 11:
		n, err := strconv.ParseUint(bpf.CString(p[8:14]), 10, 8)
		switch {
		case errors.Is(err, strconv.ErrRange):
			sum += 4000
		case errors.Is(err, strconv.ErrSyntax):
			sum += 5000
		case err != nil:
			sum += 6000
		}
		sum += uint32(n)
	}
	return sum | 0x100
}
