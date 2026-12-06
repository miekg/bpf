// Package panics checks that run-time panics end the program with result 0.
package panics

import "github.com/miekg/bpf/bpf"

var Reached uint32 // counts the runs that got past the calls below

// at panics when i is past the end of the packet. The panic must end the
// whole program, not just this function.
func at(pkt []byte, i int) uint32 {
	return uint32(pkt[i])
}

func checked(pkt []byte, i int) (uint32, bool) {
	return at(pkt, i) / 2, true // a panic two calls deep
}

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	if pkt[2] != 0 {
		v, _ := checked(pkt, int(pkt[2]))
		Reached++
		return v + 1
	}
	var a [4]uint32
	i := int(pkt[0])
	a[i] = 7 // panics when i >= 4
	return 100/uint32(pkt[1]) + a[i] + uint32(pkt[20])
}
