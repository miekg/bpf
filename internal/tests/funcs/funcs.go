// Package funcs is about functions that are passed to functions. The test
// runs Run in the kernel and as plain Go on random packets and compares.
package funcs

import (
	"math/bits"

	"github.com/miekg/bpf"
)

var (
	nums  [8]uint32
	calls uint32
	seen  = make(map[uint32]uint32, 16)
)

type acc struct{ n uint32 }

func (a *acc) add(x uint32) uint32 { a.n += x; return a.n }
func (a acc) plus(x uint32) uint32 { return a.n + x }

func with(a *acc, x uint32, f func(*acc, uint32) uint32) uint32 { return f(a, x) }

// evens uses the function it is given in a literal, which it passes on.
func evens(p []byte, f func(i int, b byte)) {
	each(p, func(i int, b byte) {
		if b&1 == 0 {
			f(i, b)
		}
	})
}

// walk calls f in the loop over a map, which is a function of its own.
func walk(f func(k, v uint32)) {
	for k, v := range seen {
		f(k, v)
	}
}

func double(x uint32) uint32 { return 2 * x }
func inc(x uint32) uint32    { return x + 1 }

// apply calls f for every number.
func apply(xs []uint32, f func(uint32) uint32) uint32 {
	sum := uint32(0)
	for _, x := range xs {
		sum += f(x)
	}
	return sum
}

// forward passes its function on.
func forward(xs []uint32, f func(uint32) uint32) uint32 { return apply(xs, f) + 1 }

func twice(f func(uint32) uint32, x uint32) uint32 { return f(f(x)) }

// each is for literals that keep their results in variables of the caller.
func each(p []byte, f func(i int, b byte)) {
	for i, b := range p {
		f(i, b)
	}
}

func find(p []byte, ok func(byte) bool) int {
	for i, b := range p {
		if ok(b) {
			return i
		}
	}
	return -1
}

// maybe has a function that may not be there.
func maybe(x uint32, f func(uint32) uint32) uint32 {
	if f == nil {
		return x
	}
	return f(x)
}

type op func(uint32) uint32

func compose(f, g op, x uint32) uint32 { return f(g(x)) }

func reduce[T any](xs []T, acc T, f func(T, T) T) T {
	for _, x := range xs {
		acc = f(acc, x)
	}
	return acc
}

// pair gets two results back.
func pair(x uint32, f func(uint32) (uint32, bool)) uint32 {
	if y, ok := f(x); ok {
		return y
	}
	return 0
}

// part has a function that gives a slice.
func part(p []byte, cut func([]byte) []byte) uint32 {
	q := cut(p)
	if len(q) == 0 {
		return 0
	}
	return uint32(q[0]) + uint32(len(q))
}

// later defers the function it is given.
func later(f func()) uint32 {
	defer f()
	calls += 2
	return calls
}

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	p := ctx.Packet()
	if len(p) < 24 {
		return 1
	}
	for i := range nums {
		nums[i] = uint32(p[8+i])
	}
	calls = 0
	n := int(p[1] & 7)
	sum := uint32(p[0]) << 24
	switch p[0] % 20 {
	case 0:
		sum += apply(nums[:n], double) + apply(nums[:n], inc)
	case 1:
		// A literal that uses nothing of this function.
		sum += apply(nums[:n], func(x uint32) uint32 { return x * x })
	case 2:
		// One that does: a variable it reads and one it changes.
		k, seen := uint32(p[2]), 0
		sum += apply(nums[:n], func(x uint32) uint32 {
			seen++
			return x ^ k
		})
		sum += uint32(seen) << 16
	case 3:
		sum += forward(nums[:n], double) + forward(nums[:], inc)
	case 4:
		sum += twice(double, uint32(p[2])) + twice(inc, 7) + twice(func(x uint32) uint32 { return x >> 1 }, uint32(p[3]))
	case 5:
		// The packet in a literal, and two variables.
		odd, last := uint32(0), -1
		each(p[4:20], func(i int, b byte) {
			if b&1 != 0 {
				odd += uint32(p[i])
				last = i
			}
		})
		sum += odd + uint32(last)&0xff
	case 6:
		want := p[2] & 0xf0
		sum += uint32(find(p[4:24], func(b byte) bool { return b&0xf0 == want }))
	case 7:
		sum += maybe(uint32(p[2]), nil) + maybe(uint32(p[3]), double)
	case 8:
		sum += compose(double, inc, uint32(p[2])) + compose(inc, op(double), uint32(p[3]))
	case 9:
		sum += reduce(nums[:n], 1, func(a, b uint32) uint32 { return a*31 + b })
		sum += uint32(reduce(p[4:8], 0, func(a, b byte) byte { return max(a, b) }))
	case 10:
		sum += pair(uint32(p[2]), func(x uint32) (uint32, bool) { return x * 3, x&1 == 0 })
	case 11:
		k := int(p[2] & 31)
		sum += part(p, func(b []byte) []byte { return b[k:] })
		sum += part(p[:k], func(b []byte) []byte { return b[:len(b)/2] })
	case 12:
		// A function that panics makes the one it was given to panic.
		i := int(p[2] & 15)
		sum += apply(nums[:n], func(x uint32) uint32 { return x + nums[i] })
	case 13:
		sum += later(func() { calls += 10 })
		sum += calls
	case 14:
		// A function of the standard library.
		sum += uint32(count(nums[:n], bits.OnesCount32))
	case 15:
		// A literal in a literal, passed on from the outer one.
		total := uint32(0)
		each(p[4:8], func(i int, b byte) {
			total += apply(nums[:n], func(x uint32) uint32 { return x + uint32(b) + uint32(i) })
		})
		sum += total
	case 16:
		// Methods as functions: of a value, and of a type.
		a := acc{uint32(p[2])}
		sum += apply(nums[:n], a.add) + apply(nums[:n], a.plus) + a.n
		sum += with(&a, 5, (*acc).add)
	case 17:
		total, at := uint32(0), 0
		evens(p[4:20], func(i int, b byte) {
			total += uint32(b)
			at += i
		})
		sum += total + uint32(at)<<8
	case 18:
		seen[uint32(p[2]&3)] = uint32(p[3])
		seen[uint32(p[4]&3)+4] = uint32(p[5])
		total := uint32(0)
		walk(func(k, v uint32) { total += k*100 + v })
		clear(seen)
		sum += total
	case 19:
		// A function in a variable, and the same one twice.
		f := inc
		g := func(x uint32) uint32 { return f(x) + uint32(n) }
		sum += compose(g, g, uint32(p[2])) + twice(g, 1)
	}
	return sum | 0x100
}

func count(xs []uint32, f func(uint32) int) int {
	n := 0
	for _, x := range xs {
		n += f(x)
	}
	return n
}
