// Package printf writes debug output to the kernel's trace buffer.
package printf

import "github.com/miekg/bpf/bpf"

var name = [8]byte{'g', 'o', '2', 'b', 'p', 'f'}

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	a := int32(pkt[0]) - 200
	b := uint64(pkt[1])<<40 | 0xbeef
	bpf.Printf("printf-test %d %x %s|\n", a, b, &name)
	bpf.Printf("printf-test width %05d %-4dend 100%%\n", pkt[2], int8(pkt[3]))
	bpf.Printf("printf-test no values\n")
	println("printf-test println", pkt[4], a < 0, -7)
	return uint32(pkt[0])
}
