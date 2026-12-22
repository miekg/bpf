package bad

import (
	"errors"
	"strconv"

	"github.com/miekg/bpf"
)

// Errs: what an error cannot be asked, and a base that is not a constant.
//
//bpf:xdp
func Errs(ctx *bpf.XDP) int {
	pkt := ctx.Packet()
	if len(pkt) < 16 {
		return 0
	}
	s := bpf.CString(pkt[0:8])
	n, err := strconv.ParseInt(s, int(pkt[8]), 64)
	if err != nil {
		return len(err.Error())
	}
	if errors.Is(err, strconv.ErrRange) {
		return 1
	}
	return int(n)
}
