//go:build bpf

package main

import (
	"net/netip"
	"testing"

	"github.com/miekg/bpf"
)

// The kernel side is ordinary Go, so it can be tested without a kernel:
//
//	go test -tags bpf ./examples/talkers
func TestCount(t *testing.T) {
	v4 := make([]byte, 60)
	v4[12], v4[13] = 0x08, 0x00
	copy(v4[26:], []byte{192, 0, 2, 7})
	v6 := make([]byte, 80)
	v6[12], v6[13] = 0x86, 0xdd
	copy(v6[22:], netip.MustParseAddr("2001:db8::1").AsSlice())
	local := make([]byte, 60)
	local[12], local[13] = 0x08, 0x00
	copy(local[26:], []byte{10, 1, 2, 3})

	ignore = netip.MustParsePrefix("10.0.0.0/8")
	for _, p := range [][]byte{v4, v6, v4, local, make([]byte, 60)} {
		if got := count(bpf.NewXDP(p)); got != bpf.XDPPass {
			t.Fatalf("count returned %d", got)
		}
	}
	if len(talkers) != 2 {
		t.Fatalf("%d addresses counted, want 2", len(talkers))
	}
	if c := talkers[netip.MustParseAddr("192.0.2.7")]; c == nil || c.Packets != 2 || c.Bytes != 120 {
		t.Errorf("192.0.2.7: %+v, want 2 packets and 120 bytes", c)
	}
	if c := talkers[netip.MustParseAddr("2001:db8::1")]; c == nil || c.Packets != 1 || c.Bytes != 80 {
		t.Errorf("2001:db8::1: %+v, want 1 packet and 80 bytes", c)
	}
}
