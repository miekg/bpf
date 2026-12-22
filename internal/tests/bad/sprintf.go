package bad

import "github.com/miekg/bpf"

// Formats: bpf.Sprintf into what is not an array of bytes, and with a
// format that is not a constant.
//
//bpf:xdp
func Formats(ctx *bpf.XDP) int {
	var n uint32
	var buf [8]byte
	format := "a"
	if ctx.IngressIfindex > 2 {
		format = "b"
	}
	return bpf.Sprintf(&n, "%d", 1) + bpf.Sprintf(&buf, format)
}
