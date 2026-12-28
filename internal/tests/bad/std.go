package bad

import (
	"encoding/hex"
	"net/netip"
	"slices"
	"time"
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

// StdSource: of the packages that have functions compiled from their own
// source, only those functions. The others are not available, and are said
// to be that where they are called.
//
//bpf:xdp
func StdSource(ctx *bpf.XDP) uint32 {
	p := ctx.Packet()
	var d [4]byte
	n, _ := hex.Decode(d[:], p[:8])
	slices.SortFunc(d[:], func(a, b byte) int { return int(a) - int(b) })
	return uint32(n) + uint32(time.Duration(p[0]).Seconds())
}
