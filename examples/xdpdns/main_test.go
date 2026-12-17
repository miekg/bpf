//go:build !bpf

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/miekg/dns"
)

// TestKernel runs the real thing on the loopback interface: the XDP program
// with the maps filled, and the userland server behind it. Every query is
// sent over UDP and the reply compared with what reply says. The counters
// then tell that the kernel answered all of them, and that userland only
// saw the queries that came back over TCP.
func TestKernel(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip(err)
	}
	// A port of our own, for the kernel and for userland.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(serve)}
	up := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(up) }
	go srv.ActivateAndServe()
	<-up
	defer srv.Shutdown()
	tl, err := net.Listen("tcp4", pc.LocalAddr().String())
	if err != nil {
		t.Skip(err)
	}
	tcp := &dns.Server{Listener: tl, Handler: dns.HandlerFunc(serve)}
	go tcp.ActivateAndServe()
	defer tcp.Shutdown()

	objs, err := Load()
	if ve := new(ebpf.VerifierError); errors.As(err, &ve) {
		t.Fatalf("the verifier rejects the program: %+v", err)
	}
	if err != nil {
		t.Skipf("cannot load the program here: %v", err)
	}
	defer objs.Close()
	objs.Port.Store(uint16(port))
	if _, _, err := fill(objects{objs}); err != nil {
		t.Fatal(err)
	}
	l, err := objs.AttachServe(lo.Index)
	if err != nil {
		t.Skipf("cannot attach to lo: %v", err)
	}
	defer l.Close()

	server := fmt.Sprintf("127.0.0.1:%d", port)
	client := new(dns.Client)
	inUserland := slow.Load()
	sent, overTCP := uint64(0), uint64(0)
	ask := func(x exchange) *dns.Msg {
		sent++
		got, _, err := client.Exchange(x.q, server)
		if err != nil {
			t.Fatalf("%s: %v", x.what, err)
		}
		return got
	}
	for _, x := range exchanges() {
		got := ask(x)
		if !check(t, x, got) {
			continue
		}
		// Too large for UDP: the whole reply comes over TCP.
		if n := size(reply(x.q)); n <= x.room() {
			t.Errorf("%s: truncated, but at most %d bytes fit in %d", x.what, n, x.room())
		}
		if got, _, err = (&dns.Client{Net: "tcp"}).Exchange(x.q, server); err != nil {
			t.Fatalf("%s over TCP: %v", x.what, err)
		}
		overTCP++
		if want := reply(x.q); folded(got) != folded(want) {
			t.Errorf("%s over TCP:\ngot  %s\nwant %s", x.what, folded(got), folded(want))
		}
	}
	odd, rcodes := oddities()
	for i, x := range odd {
		if got := ask(x); got.Rcode != rcodes[i] || got.Truncated {
			t.Errorf("%s: %s, want %s", x.what, dns.RcodeToString[got.Rcode], dns.RcodeToString[rcodes[i]])
		}
	}

	k := objs.Served.Load()
	answered := uint64(0)
	for i, n := range k {
		if i != Dropped {
			answered += n
		}
		if n == 0 && i != Dropped {
			t.Errorf("counter %d is zero: %v", i, k)
		}
	}
	if answered != sent || k[Dropped] != 0 {
		t.Errorf("the kernel answered %d of %d queries and dropped %d: %v", answered, sent, k[Dropped], k)
	}
	if n := slow.Load() - inUserland; n != overTCP || overTCP == 0 {
		t.Errorf("userland answered %d queries, want the %d that came over TCP", n, overTCP)
	}
}
