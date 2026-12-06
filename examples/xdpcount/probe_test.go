//go:build bpf

package main

import (
	"testing"

	"github.com/miekg/bpf/bpf"
)

// The kernel side is ordinary Go, so it can be tested without a kernel:
//
//	go test -tags bpf ./examples/xdpcount
func TestCount(t *testing.T) {
	udp := make([]byte, 64)
	udp[12], udp[13] = 0x08, 0x00 // IPv4
	udp[23] = 17                  // UDP

	for i := 0; i < 2; i++ {
		if got := count(bpf.NewXDP(udp)); got != bpf.XDPPass {
			t.Fatalf("count returned %d", got)
		}
	}
	c := packets[Proto{EtherType: 0x0800, IPProto: 17}]
	if c == nil || c.Packets != 2 || c.Bytes != 128 {
		t.Fatalf("counter is %+v, want 2 packets and 128 bytes", c)
	}
}
