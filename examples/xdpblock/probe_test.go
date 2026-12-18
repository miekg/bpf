//go:build bpf

package main

import (
	"net/netip"
	"testing"

	"github.com/miekg/bpf/bpf"
)

// The kernel side is ordinary Go, so it can be tested without a kernel:
//
//	go test -tags bpf ./examples/xdpblock
func TestBlock(t *testing.T) {
	packet := func(src string) []byte {
		ip := netip.MustParseAddr(src)
		pkt := make([]byte, 64)
		if ip.Is4() {
			pkt[12], pkt[13] = 0x08, 0x00
			copy(pkt[14+12:], ip.AsSlice())
		} else {
			pkt[12], pkt[13] = 0x86, 0xdd
			copy(pkt[14+8:], ip.AsSlice())
		}
		return pkt
	}
	for _, bad := range []string{"192.0.2.7", "2001:db8::7"} {
		a := Addr(netip.MustParseAddr(bad).As16())
		blocked[a] = 0
		maybe[a] = struct{}{}
	}
	for src, want := range map[string]int{
		"192.0.2.7":   bpf.XDPDrop,
		"192.0.2.8":   bpf.XDPPass,
		"2001:db8::7": bpf.XDPDrop,
		"2001:db8::8": bpf.XDPPass,
	} {
		if got := entry(bpf.NewXDP(packet(src))); got != want {
			t.Errorf("a packet from %s: verdict %d, want %d", src, got, want)
		}
	}
	if n := blocked[Addr(netip.MustParseAddr("192.0.2.7").As16())]; n != 1 {
		t.Errorf("%d packets counted for 192.0.2.7, want 1", n)
	}
	// An empty slot lets everything of that kind through.
	stages[v4] = nil
	if got := entry(bpf.NewXDP(packet("192.0.2.7"))); got != bpf.XDPPass {
		t.Errorf("with no IPv4 stage: verdict %d", got)
	}
}
