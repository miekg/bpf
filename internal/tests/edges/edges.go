// Package edges is about the corners of functions as arguments, interfaces,
// errors and slices as arrays: the cases that are easy to leave out. The
// test runs Run in the kernel and as plain Go on random packets and compares.
package edges

import (
	"errors"

	"github.com/miekg/bpf"
	"github.com/miekg/bpf/internal/tests/edges/part"
)

var buf [32]byte

// Nothing is ever put into a ghost.
type ghost interface{ boo() uint32 }

type shape interface{ area() uint32 }

type side uint32

func (s side) area() uint32 { return uint32(s * s) }

func haunt(g ghost) uint32 {
	if g == nil {
		return 7
	}
	return g.boo()
}

func asGhost(s shape) uint32 {
	if _, ok := s.(ghost); ok {
		return 1
	}
	return s.(ghost).boo() // always a panic
}

// six is given more than fits in the five registers of a call: two numbers,
// and a function with four variables.
func six(a, b uint32, f func(uint32) uint32) uint32 { return f(a) + f(b) }

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	p := ctx.Packet()
	if len(p) < 24 {
		return 1
	}
	sum := uint32(p[0]) << 24
	n := int(p[1] & 31)
	switch p[0] % 8 {
	case 0:
		var g ghost
		sum += haunt(g)
	case 1:
		sum += asGhost(side(p[2]))
	case 2:
		// A slice of memory as an array: all four bytes must be there.
		copy(buf[:], p[4:24])
		a := [4]byte(buf[n : n+4])
		sum += uint32(a[0]) + uint32(a[3])<<8
	case 3:
		// And as a pointer to one, which is written through.
		q := (*[4]byte)(buf[n:])
		q[2] = p[2]
		sum += uint32(buf[(n+2)&31]) + uint32(q[1])
	case 4:
		q := (*[8]byte)(p[n:])
		sum += uint32(q[0]) + uint32(q[7])<<8
	case 5:
		// The error of a library.
		b, err := part.First(p[:n&1])
		switch {
		case err == part.ErrEmpty:
			sum += 100
		case errors.Is(err, nil):
			sum += uint32(b)
		}
		// And its variables: tables, and a counter it keeps.
		sum ^= part.Weigh(p[3])
	case 6:
		w, x, y, z := uint32(p[2]), uint32(p[3]), uint32(p[4]), uint32(p[5])
		sum += six(1, 2, func(v uint32) uint32 {
			w++
			return v*w + x - y + z
		})
		sum += w
	case 7:
		var s shape = side(p[2])
		var t shape = side(p[3])
		if s == t {
			sum += 50
		}
		sum += s.area()
	}
	return sum | 0x100
}
