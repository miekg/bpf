// Package reject holds a program that compiles but that the kernel verifier
// refuses. The test checks that the refusal quotes the Go source line.
package reject

import "github.com/miekg/bpf/bpf"

func bump(ctx *bpf.XDP) {
	ctx.IngressIfindex++ // the XDP context is read-only
}

//bpf:xdp
func Run(ctx *bpf.XDP) int {
	pkt := ctx.Packet()
	if pkt[0] == 0 {
		return bpf.XDPDrop
	}
	bump(ctx)
	return bpf.XDPPass
}
