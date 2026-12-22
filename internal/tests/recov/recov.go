// Package recov exercises recover. The test runs the programs both in the
// kernel and as plain Go and compares the results.
package recov

import "github.com/miekg/bpf"

var recovered uint32

func mix(h, v uint64) uint64 {
	h ^= v
	h *= 0x100000001b3
	return h
}

// at is b[i], or a mark and false where there is no such byte: the panic of
// the index is recovered from, and the results are set by the deferred
// function.
func at(b []byte, i int) (v byte, ok bool) {
	defer func() {
		if recover() != nil {
			v, ok = 0xee, false
		}
	}()
	v = b[i]
	return v, true
}

// div panics for a divisor of zero and does not recover: the caller does.
func div(a, b uint32) uint32 { return a / b }

// quiet recovers and leaves its result as it was when the panic came.
func quiet(a, b uint32) (r uint32) {
	defer func() { recover() }()
	r = 1000
	r += div(a, b)
	return r + 1
}

// asked calls recover where nothing is panicking, and where it is not
// deferred.
func asked() uint64 {
	if recover() != nil {
		return 1
	}
	return 2
}

//bpf:xdp
func Run(ctx *bpf.XDP) (ret uint32) {
	defer func() {
		if r := recover(); r != nil {
			recovered++
			ret = 77
		}
	}()
	pkt := ctx.Packet()
	if len(pkt) < 16 {
		return 1
	}
	h := uint64(len(pkt))
	v, ok := at(pkt, int(pkt[0])&63)
	h = mix(h, uint64(v))
	if ok {
		h = mix(h, 3)
	}
	h = mix(h, uint64(quiet(uint32(pkt[1]), uint32(pkt[2]&3))))
	h = mix(h, asked())
	if pkt[3] == 9 {
		panic("nine")
	}
	h = mix(h, uint64(div(uint32(h), uint32(pkt[4]&7)))) // recovered from here, in Run
	return uint32(h) | 2
}

// Plain has a deferred call that does not recover next to one that does.
//
//bpf:xdp
func Plain(ctx *bpf.XDP) (ret uint32) {
	n := uint32(0)
	defer func() { ret += n }()
	defer func() {
		if recover() != nil {
			ret = 500
		}
	}()
	pkt := ctx.Packet()
	if len(pkt) < 16 {
		return 1
	}
	n = uint32(pkt[5])
	return uint32(pkt[int(pkt[6])&63]) + 4
}
