package bad

import (
	"strings"

	"github.com/miekg/bpf"
)

// Sets: a set of characters that is not a constant, and one that is not
// ASCII.
//
//bpf:xdp
func Sets(ctx *bpf.XDP) int {
	pkt := ctx.Packet()
	if len(pkt) < 16 {
		return 0
	}
	w, x := bpf.CString(pkt[0:8]), bpf.CString(pkt[8:16])
	return len(strings.Trim(w, x)) + strings.IndexAny(w, "é!")
}
