// Package resize changes the size of the packet. The test compares both the
// result and the packet that comes out with a run as plain Go.
package resize

import "github.com/miekg/bpf/bpf"

var Coarse, Boot, Jiffies uint64

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	// Helpers that only need to pass the verifier here.
	Coarse, Boot, Jiffies = bpf.KtimeGetCoarseNs(), bpf.KtimeGetBootNs(), bpf.Jiffies64()
	if bpf.GetNumaNodeID() > 1024 {
		return uint32(bpf.Redirect(1, 0))
	}

	pkt := ctx.Packet()
	switch pkt[0] & 3 {
	case 0: // push a 4 byte tag in front
		if ctx.AdjustHead(-4) != 0 {
			return bpf.XDPAborted
		}
		pkt = ctx.Packet() // the old slice is gone
		pkt[0], pkt[1], pkt[2], pkt[3] = 0xde, 0xad, 0xbe, 0xef
	case 1: // pop two bytes
		if ctx.AdjustHead(2) != 0 {
			return bpf.XDPAborted
		}
		pkt = ctx.Packet()
	case 2: // trim up to seven bytes off the end
		if ctx.AdjustTail(-int(pkt[1]&7)) != 0 {
			return bpf.XDPAborted
		}
		pkt = ctx.Packet()
	default: // grow by three bytes
		if ctx.AdjustTail(3) != 0 {
			return bpf.XDPAborted
		}
		pkt = ctx.Packet()
		pkt[64] = 0x7f // one of the new bytes
	}
	return uint32(pkt[0]) | uint32(pkt[5])<<8 | 1<<16
}
