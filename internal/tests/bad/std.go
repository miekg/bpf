package bad

import (
	"net/netip"
	"unicode/utf8"

	"github.com/miekg/bpf"
)

// Std: what is not there of the packages that are written again.
//
//bpf:xdp
func Std(ctx *bpf.XDP) uint32 {
	p := ctx.Packet()
	a, err := netip.ParseAddr(bpf.CString(p[:16])) // text
	if err != nil || utf8.RuneCountInString(a.Zone()) > 0 {
		return 1
	}
	return 0
}
