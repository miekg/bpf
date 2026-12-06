// Package panics checks that run-time panics end the program with result 0.
package panics

import "github.com/miekg/bpf/bpf"

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	var a [4]uint32
	i := int(pkt[0])
	a[i] = 7 // panics when i >= 4
	return 100/uint32(pkt[1]) + a[i] + uint32(pkt[20])
}
