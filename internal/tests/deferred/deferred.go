// Package deferred exercises defer. The test runs Run both in the kernel and
// as plain Go and compares what it returns and the order in which the
// deferred calls ran, also when the program panics.
package deferred

import "github.com/miekg/bpf/bpf"

// Order records the deferred calls of one run, four bits each.
var Order uint64

func note(k uint64) { Order = Order<<4 | k }

type pair struct {
	a, b uint8
}

func (p pair) note() { note(uint64(p.a+p.b) & 15) }

func many(a, b, c, d, e, f uint64, s []byte) {
	note((a + b + c + d + e + f + uint64(len(s))) & 15)
}

// at panics when i is past the end of s, as a deferred call may.
func at(s []byte, i int) { note(uint64(s[i]) & 15) }

func inner(pkt []byte, i int) uint64 {
	defer note(1)
	if pkt[0]&1 == 0 {
		defer note(2) // only on some paths
	}
	k := uint64(pkt[1]&3) + 4
	defer note(k) // the argument as it is now
	k = 9

	x := uint64(pkt[i]) // panics when i >= 64: the three above still run
	if x > 200 {
		return x + k
	}
	defer pair{pkt[3], pkt[4]}.note()
	defer many(1, 2, 3, 4, 5, x, pkt[10:14])
	return x * 2
}

func risky(pkt []byte) uint64 {
	defer note(10)
	defer at(pkt[:8], int(pkt[5]&15)) // panics for 8 and up
	defer func(k uint64) { note(k) }(11)
	return uint64(pkt[6])
}

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	if len(pkt) < 64 {
		return 1
	}
	Order = 0
	defer note(15)
	v := inner(pkt, int(pkt[2]&127))
	if pkt[7]&1 == 0 {
		v += risky(pkt)
	}
	return uint32(v)<<1 | 1
}
