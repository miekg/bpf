// Package arith exercises integer semantics. The test runs Run both in the
// kernel and as plain Go and compares the results.
package arith

import (
	"encoding/binary"

	"github.com/miekg/bpf/bpf"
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
	for i := 0; i < n; i++ {
		s += uint32(p[i]) << (uint(i) & 7)
	}
	return s
}

func fill(p *pair, x uint8) {
	p.a = uint16(x) * 300
	p.b = -int32(x) * 70000
	for i := 0; i < 4; i++ {
		p.c[i] = x + uint8(i)*77
	}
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

	var p pair
	fill(&p, a)
	h = mix(h, uint64(p.a)+uint64(p.b)+uint64(p.c[int(a)&3]))
	cp := p
	cp.b++
	h = mix(h, uint64(cp.b)-uint64(p.b))

	// Parallel assignment in a loop: both variables change at once.
	x, y := uint32(a), uint32(w)
	for i := 0; i < 10; i++ {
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
