// Package arith exercises integer semantics. The test runs Run both in the
// kernel and as plain Go and compares the results.
package arith

import (
	"encoding/binary"
	"math/bits"
	"time"

	"github.com/miekg/bpf"
)

type pair struct {
	a uint16
	b int32
	c [4]uint8
}

func mix(h, v uint64) uint64 {
	h ^= v
	h *= 0x100000001b3
	return h
}

func clamp(x, lo, hi int32) int32 {
	if x < lo {
		return lo
	}
	if x > hi {
		return hi
	}
	return x
}

func sum(p []byte, n int) uint32 {
	var s uint32
	for i := range n {
		s += uint32(p[i]) << (uint(i) & 7)
	}
	return s
}

func fill(p *pair, x uint8) {
	p.a = uint16(x) * 300
	p.b = -int32(x) * 70000
	for i := range 4 {
		p.c[i] = x + uint8(i)*77
	}
}

// bitops exercises math/bits, with zero for some of the values every other
// time.
func bitops(h uint64, a uint8, b int8, w uint16, d uint32, q uint64) uint64 {
	k := int(b)
	if a&1 == 0 {
		a, d = 0, 0
	}
	if b&1 == 0 {
		w, q = 0, 0
	}
	h = mix(h, uint64(bits.OnesCount8(a)+bits.OnesCount16(w)<<8+bits.OnesCount32(d)<<16+bits.OnesCount64(q)<<24+bits.OnesCount(uint(q)>>1)<<32))
	h = mix(h, uint64(bits.Len8(a)+bits.Len16(w)<<8+bits.Len32(d)<<16+bits.Len64(q)<<24+bits.Len(uint(q)>>1)<<32))
	h = mix(h, uint64(bits.LeadingZeros8(a)+bits.LeadingZeros16(w)<<8+bits.LeadingZeros32(d)<<16+bits.LeadingZeros64(q)<<24+bits.LeadingZeros(uint(q)>>1)<<32))
	h = mix(h, uint64(bits.TrailingZeros8(a)+bits.TrailingZeros16(w)<<8+bits.TrailingZeros32(d)<<16+bits.TrailingZeros64(q)<<24+bits.TrailingZeros(uint(q)<<1)<<32))
	h = mix(h, uint64(bits.RotateLeft8(a, k))+uint64(bits.RotateLeft16(w, k))<<8+uint64(bits.RotateLeft32(d, k))<<24)
	h = mix(h, bits.RotateLeft64(q, k)^uint64(bits.RotateLeft(uint(q), -k)))
	h = mix(h, uint64(bits.RotateLeft8(a, 3))+uint64(bits.RotateLeft32(d, -7))<<8+bits.RotateLeft64(q, 64))

	// A table indexed by a bit count: the compiler checks the index.
	var seen [65]uint8
	seen[bits.Len64(q)]++
	seen[bits.TrailingZeros64(q)] += 2
	h = mix(h, uint64(seen[64])<<8|uint64(seen[0]))

	// Sums and differences with a carry, a few words long.
	x, y := q|uint64(d), ^q>>(a&7)
	lo, c := bits.Add64(x, y, uint64(a>>7))
	hi, c2 := bits.Add64(y, x, c)
	h = mix(h, lo^hi+c2)
	lo, c = bits.Sub64(x, y, uint64(a>>7))
	hi, c2 = bits.Sub64(y, x, c)
	h = mix(h, lo^hi+c2)
	s, sc := bits.Add(uint(x), uint(x), 1)
	t, tc := bits.Sub(uint(y), uint(x), 1)
	h = mix(h, uint64(s^t)+uint64(sc)<<1+uint64(tc))
	l32, c32 := bits.Add32(d, uint32(q), uint32(a>>7))
	m32, b32 := bits.Sub32(d, uint32(q), c32)
	h = mix(h, uint64(l32)<<32|uint64(m32)+uint64(b32)<<7)

	// The bits the other way round.
	h = mix(h, uint64(bits.Reverse8(a))+uint64(bits.Reverse16(w))<<8+uint64(bits.Reverse32(d))<<24)
	h = mix(h, bits.Reverse64(q)^uint64(bits.Reverse(uint(q)>>3)))

	// Products twice as wide as what is multiplied.
	ph, pl := bits.Mul64(x, y)
	h = mix(h, ph^pl)
	ph, pl = bits.Mul64(q, q)
	h = mix(h, ph+pl)
	uh, ul := bits.Mul(uint(y), uint(d))
	h = mix(h, uint64(uh)^uint64(ul))
	p32, q32 := bits.Mul32(d, uint32(q))
	h = mix(h, uint64(p32)<<32|uint64(q32))

	// A duration in larger units, above and below zero.
	for _, t := range [...]time.Duration{time.Duration(q), time.Duration(d), -time.Duration(w) * time.Millisecond, 1500 * time.Microsecond} {
		h = mix(h, uint64(t.Milliseconds())^uint64(t.Microseconds())<<1^uint64(t.Nanoseconds())<<2)
	}

	// The byte order of the machine.
	var buf [16]byte
	binary.NativeEndian.PutUint64(buf[:], q)
	binary.NativeEndian.PutUint32(buf[8:], d)
	binary.NativeEndian.PutUint16(buf[12:], w)
	h = mix(h, binary.LittleEndian.Uint64(buf[:])^binary.BigEndian.Uint64(buf[8:]))
	h = mix(h, binary.NativeEndian.Uint64(buf[8:])^uint64(binary.NativeEndian.Uint32(buf[4:]))^uint64(binary.NativeEndian.Uint16(buf[14:]))<<40)

	// Numbers at any place in an array on the stack, where the verifier
	// wants a multiple of their size: here, and in a function given a
	// slice of it.
	h = mix(h, binary.BigEndian.Uint64(buf[3:])^binary.LittleEndian.Uint64(buf[5:])<<1)
	h = mix(h, uint64(binary.BigEndian.Uint32(buf[1:]))^uint64(binary.LittleEndian.Uint32(buf[10:]))<<32^uint64(binary.BigEndian.Uint16(buf[13:]))<<16)
	binary.BigEndian.PutUint64(buf[1:], q^uint64(d))
	binary.LittleEndian.PutUint32(buf[9:], d+1)
	binary.BigEndian.PutUint16(buf[13:], w+1)
	binary.NativeEndian.PutUint16(buf[int(a&1):], w)
	h = mix(h, binary.LittleEndian.Uint64(buf[:])^binary.BigEndian.Uint64(buf[8:]))
	h = mix(h, fields(buf[1:], buf[2+a&3:]))
	fields(scratch[1:], scratch[3:])
	h = mix(h, binary.LittleEndian.Uint64(scratch[:])^binary.LittleEndian.Uint64(scratch[7:]))
	return h
}

// scratch is not on the stack: numbers go in and out of it whole.
var scratch [16]byte

// fields reads numbers out of a and writes one into b, slices of what the
// caller chose.
func fields(a, b []byte) uint64 {
	if len(a) < 12 || len(b) < 8 {
		return 0
	}
	n := binary.BigEndian.Uint64(a) ^ uint64(binary.LittleEndian.Uint32(a[8:]))<<3
	binary.LittleEndian.PutUint64(b, n)
	return n ^ uint64(binary.BigEndian.Uint16(b[3:]))
}

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	a := pkt[0]
	b := int8(pkt[1])
	w := binary.BigEndian.Uint16(pkt[2:4])
	d := binary.LittleEndian.Uint32(pkt[4:8])
	q := binary.BigEndian.Uint64(pkt[8:])
	sh := uint(pkt[16])

	h := uint64(14695981039346656037)
	h = mix(h, uint64(a)+uint64(w))
	h = mix(h, uint64(int64(b)*int64(int32(d))))
	h = mix(h, uint64(uint8(a*3+200)))
	h = mix(h, uint64(int16(w)>>3))
	h = mix(h, uint64(w>>3))
	h = mix(h, uint64(d<<sh))
	h = mix(h, q>>sh)
	h = mix(h, uint64(int64(q)>>sh))
	h = mix(h, uint64(d/(uint32(a)+1)))
	h = mix(h, uint64(int32(d)/(int32(b)*2+1)))
	h = mix(h, uint64(int32(d)%(int32(b)*2+1)))
	// Signed division and remainder for every combination of signs, and
	// the one case that overflows.
	n, m := int64(int8(a))*int64(d), int64(b)*3+1
	h = mix(h, uint64(n/m))
	h = mix(h, uint64(n%m))
	h = mix(h, uint64(int16(w)/(int16(b)|1)))
	h = mix(h, uint64(int16(w)%(int16(b)|1)))
	lowest := int64(-1 << 63)
	h = mix(h, uint64(lowest/(int64(b&1)*2-1))+uint64(lowest%(int64(b)|1)))
	h = mix(h, q%uint64(w+1))
	h = mix(h, uint64(^d)&^uint64(w))
	h = mix(h, uint64(-int32(d)))
	h = mix(h, uint64(clamp(int32(d), -1000, int32(w))))
	h = mix(h, uint64(sum(pkt, 12)))
	h = bitops(h, a, b, w, d, q)

	var p pair
	fill(&p, a)
	h = mix(h, uint64(p.a)+uint64(p.b)+uint64(p.c[int(a)&3]))
	cp := p
	cp.b++
	h = mix(h, uint64(cp.b)-uint64(p.b))

	// Parallel assignment in a loop: both variables change at once.
	x, y := uint32(a), uint32(w)
	for range 10 {
		x, y = y, x+y
	}
	h = mix(h, uint64(x)<<32|uint64(y))

	if a > 100 && b < 0 || w == 0x1234 {
		h = mix(h, 1)
	} else if !(d > 1<<31) {
		h = mix(h, 2)
	}
	switch a & 3 {
	case 0:
		h++
	case 1, 2:
		h += 7
	default:
		h -= 3
	}
	return uint32(h) ^ uint32(h>>32)
}
