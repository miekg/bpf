//go:build !bpf

package main

import (
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestMain(m *testing.M) {
	if err := load("example.org.zone"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// show is a reply in a form that can be compared: the order of records
// within a section does not matter, nor does EDNS.
func show(m *dns.Msg) string { return render(m, false) }

// fold is show without regard to the case of names: a name in a reply that
// points back into the question is spelled the way the client spelled it.
func fold(m *dns.Msg) string { return render(m, true) }

func render(m *dns.Msg, lower bool) string {
	section := func(rrs []dns.RR) string {
		var s []string
		for _, rr := range rrs {
			if rr.Header().Rrtype != dns.TypeOPT {
				line := strings.Join(strings.Fields(rr.String()), " ")
				if lower {
					line = strings.ToLower(line)
				}
				s = append(s, line)
			}
		}
		sort.Strings(s)
		return strings.Join(s, "; ")
	}
	flags := ""
	if m.Authoritative {
		flags += " aa"
	}
	if m.Truncated {
		flags += " tc"
	}
	if m.RecursionDesired {
		flags += " rd"
	}
	if m.RecursionAvailable {
		flags += " ra"
	}
	return fmt.Sprintf("%s%s | %s | %s | %s", dns.RcodeToString[m.Rcode], flags, section(m.Answer), section(m.Ns), section(m.Extra))
}

const soa = "example.org. 300 IN SOA ns1.example.org. hostmaster.example.org. 2026121501 7200 3600 1209600 300"

// TestReply checks what the server says: the DNS part of it.
func TestReply(t *testing.T) {
	for _, tc := range []struct {
		name  string
		qtype uint16
		want  string
	}{
		{"example.org.", dns.TypeA, "NOERROR aa | example.org. 300 IN A 192.0.2.1 |  | "},
		{"eXample.ORG.", dns.TypeA, "NOERROR aa | eXample.ORG. 300 IN A 192.0.2.1 |  | "},
		{"multi.example.org.", dns.TypeA, "NOERROR aa | multi.example.org. 300 IN A 192.0.2.10; multi.example.org. 300 IN A 192.0.2.11 |  | "},
		// With the addresses of the names the records point to.
		{"example.org.", dns.TypeMX, "NOERROR aa | example.org. 300 IN MX 10 mail.example.org. |  | mail.example.org. 300 IN A 192.0.2.25; mail.example.org. 300 IN AAAA 2001:db8::25"},
		{"example.org.", dns.TypeNS, "NOERROR aa | example.org. 300 IN NS ns1.example.org.; example.org. 300 IN NS ns2.example.org. |  | ns1.example.org. 300 IN A 192.0.2.53; ns2.example.org. 300 IN A 192.0.2.54; ns2.example.org. 300 IN AAAA 2001:db8::54"},
		// The name exists, the type does not.
		{"ns1.example.org.", dns.TypeAAAA, "NOERROR aa |  | " + soa + " | "},
		{"deep.example.org.", dns.TypeA, "NOERROR aa |  | " + soa + " | "}, // an empty non-terminal
		// The name does not exist.
		{"nope.example.org.", dns.TypeA, "NXDOMAIN aa |  | " + soa + " | "},
		{"b.a.deep.example.org.", dns.TypeTXT, "NXDOMAIN aa |  | " + soa + " | "},
		// Aliases, inside the zone and out of it.
		{"www.example.org.", dns.TypeA, "NOERROR aa | example.org. 300 IN A 192.0.2.1; www.example.org. 300 IN CNAME example.org. |  | "},
		{"www.example.org.", dns.TypeSRV, "NOERROR aa | www.example.org. 300 IN CNAME example.org. | " + soa + " | "},
		{"www.example.org.", dns.TypeCNAME, "NOERROR aa | www.example.org. 300 IN CNAME example.org. |  | "},
		{"ext.example.org.", dns.TypeA, "NOERROR aa | ext.example.org. 300 IN CNAME www.example.net. |  | "},
		// Wildcards: for names that do not exist, below the closest one
		// that does.
		{"x.any.example.org.", dns.TypeA, "NOERROR aa | x.any.example.org. 300 IN A 192.0.2.99 |  | "},
		{"y.X.any.example.org.", dns.TypeA, "NOERROR aa | y.X.any.example.org. 300 IN A 192.0.2.99 |  | "},
		{"x.any.example.org.", dns.TypeTXT, "NOERROR aa |  | " + soa + " | "},
		{"here.any.example.org.", dns.TypeMX, "NOERROR aa |  | " + soa + " | "},
		{"x.here.any.example.org.", dns.TypeA, "NXDOMAIN aa |  | " + soa + " | "},
		{"*.any.example.org.", dns.TypeA, "NOERROR aa | *.any.example.org. 300 IN A 192.0.2.99 |  | "},
		// A delegation: not ours to answer, with the way there.
		{"sub.example.org.", dns.TypeA, "NOERROR |  | sub.example.org. 300 IN NS ns.sub.example.org. | ns.sub.example.org. 300 IN A 192.0.2.200"},
		{"x.y.sub.example.org.", dns.TypeMX, "NOERROR |  | sub.example.org. 300 IN NS ns.sub.example.org. | ns.sub.example.org. 300 IN A 192.0.2.200"},
		{"ns.sub.example.org.", dns.TypeA, "NOERROR |  | sub.example.org. 300 IN NS ns.sub.example.org. | ns.sub.example.org. 300 IN A 192.0.2.200"},
		{"sub.example.org.", dns.TypeDS, "NOERROR aa |  | " + soa + " | "},
		// Not a zone of this server.
		{"example.com.", dns.TypeA, "REFUSED |  |  | "},
		{"org.", dns.TypeNS, "REFUSED |  |  | "},
	} {
		if got := show(reply(query(tc.name, tc.qtype))); got != tc.want {
			t.Errorf("%s %s:\ngot  %s\nwant %s", tc.name, dns.TypeToString[tc.qtype], got, tc.want)
		}
	}

	// Other classes, other operations, and questions that are not one.
	m := query("example.org.", dns.TypeA)
	m.Question[0].Qclass = dns.ClassCHAOS
	if got := reply(m).Rcode; got != dns.RcodeRefused {
		t.Errorf("class CH: %s", dns.RcodeToString[got])
	}
	m = query("example.org.", dns.TypeA)
	m.Opcode = dns.OpcodeNotify
	if got := reply(m).Rcode; got != dns.RcodeNotImplemented {
		t.Errorf("a NOTIFY: %s", dns.RcodeToString[got])
	}
	m = query("example.org.", dns.TypeA)
	m.Question = append(m.Question, m.Question[0])
	if got := reply(m).Rcode; got != dns.RcodeFormatError {
		t.Errorf("two questions: %s", dns.RcodeToString[got])
	}
}

// memory holds the tables as the kernel has them, and looks replies up in
// them the way probe.go does.
type memory struct {
	answers map[Question]Answer
	nodes   map[NodeKey]Node
}

func (t *memory) answer(q Question, a Answer) error { t.answers[q] = a; return nil }
func (t *memory) node(k NodeKey, n Node) error      { t.nodes[k] = n; return nil }

// lookup returns the DNS message the kernel would send for a query, or
// false if it would leave the query to userland.
func (t *memory) lookup(r *dns.Msg) ([]byte, bool) {
	packed, err := r.Pack()
	if err != nil {
		return nil, false
	}
	q := r.Question[0]
	asked := packed[12 : 12+len(wire(q.Name))+4] // the question as it was asked
	var head, data []byte
	size := uint16(Pass)
	if a, ok := t.answers[question(q.Name, q.Qtype)]; ok {
		head, data, size = a.Head[:], a.Data[:], a.Len
	} else {
		// The closest name that exists.
		name := dns.CanonicalName(q.Name)
		var n Node
		found := false
		for at := name; !found; at = parent(at) {
			w := wire(at)
			key := NodeKey{Bits: uint32(8 * len(w))}
			for i, c := range w {
				key.Name[len(w)-1-i] = c
			}
			n, found = t.nodes[key]
			switch {
			case found && at == name:
				head, data, size = n.Self.Head[:], n.Self.Data[:], n.Self.Len
			case found:
				head, data, size = n.Below.Head[:], n.Below.Data[:], n.Below.Len
				if n.Wild {
					star := "*." + strings.TrimPrefix(at, ".")
					if a, ok := t.answers[question(star, q.Qtype)]; ok {
						head, data, size = a.Head[:], a.Data[:], a.Len
					}
				}
			case at == ".":
				return nil, false
			}
		}
	}
	if int(size) > len(data) {
		return nil, false
	}
	msg := append([]byte(nil), packed[:2]...)
	msg = append(msg, head...)
	msg[2] |= packed[2] & 1 // recursion desired
	msg = append(msg, asked...)
	return append(msg, data[:size]...), true
}

// questions is a list of queries that goes through every kind of reply.
func questions() (qs []*dns.Msg) {
	types := []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeNS, dns.TypeMX, dns.TypeTXT, dns.TypeSOA, dns.TypeCNAME, dns.TypeSRV, dns.TypeDS, dns.TypeANY, 99}
	var names []string
	for _, z := range zones {
		for name := range z.rrs {
			names = append(names, name, "nope."+name, "a.B.c."+name, strings.ToUpper(name))
		}
	}
	names = append(names, "deep.example.org.", "x.Deep.example.org.", "x.any.example.org.", "p.q.r.ANY.example.org.",
		"x.here.any.example.org.", "example.com.", "org.", ".", "www.example.net.")
	sort.Strings(names)
	for i, name := range names {
		for j, qtype := range types {
			m := query(name, qtype)
			m.RecursionDesired = (i+j)%2 == 0
			qs = append(qs, m)
		}
	}
	return qs
}

// TestTables fills the tables as for the kernel, looks queries up in them as
// the kernel does, and checks that what comes out is what reply says.
func TestTables(t *testing.T) {
	mem := &memory{answers: map[Question]Answer{}, nodes: map[NodeKey]Node{}}
	names, replies, err := fill(mem)
	if err != nil {
		t.Fatal(err)
	}
	if names != len(mem.nodes) || replies != len(mem.answers) || names < 15 {
		t.Fatalf("%d names and %d replies, in tables of %d and %d", names, replies, len(mem.nodes), len(mem.answers))
	}
	served := 0
	for _, q := range questions() {
		what := fmt.Sprintf("%s %s", q.Question[0].Name, dns.TypeToString[q.Question[0].Qtype])
		want := reply(q)
		msg, ok := mem.lookup(q)
		if !ok {
			// Left to userland: not a zone of ours, or too large.
			if want.Rcode != dns.RcodeRefused && want.Len() <= MaxMessage {
				t.Errorf("%s: not in the tables, but the reply is %s", what, show(want))
			}
			continue
		}
		served++
		got := new(dns.Msg)
		if err := got.Unpack(msg); err != nil {
			t.Errorf("%s: the reply in the tables does not parse: %v\n% x", what, err, msg)
			continue
		}
		if fold(got) != fold(want) || got.Id != q.Id || !got.Response || got.Question[0] != q.Question[0] {
			t.Errorf("%s:\ntables %s\nreply  %s", what, fold(got), fold(want))
		}
	}
	if served < 300 {
		t.Errorf("only %d queries were answered from the tables", served)
	}
}

// TestKernel runs the real thing on the loopback interface: the XDP program
// with the maps filled, and the userland server behind it. Every query is
// sent over UDP and the reply compared with what reply says. The counters
// then tell that the kernel answered what the tables can answer.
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
	if err != nil {
		t.Skipf("cannot load the program here: %v", err)
	}
	defer objs.Close()
	objs.Port.Store(uint16(port))
	mem := &memory{answers: map[Question]Answer{}, nodes: map[NodeKey]Node{}}
	if _, _, err := fill(mem); err != nil {
		t.Fatal(err)
	}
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
	inKernel, inUserland := uint64(0), slow.Load()
	truncated, overTCP := 0, uint64(0)
	for i, q := range questions() {
		what := fmt.Sprintf("%s %s", q.Question[0].Name, dns.TypeToString[q.Question[0].Qtype])
		edns := i%3 == 0
		if edns {
			q.SetEdns0(4096, i%2 == 0)
		}
		if _, ok := mem.lookup(q); ok {
			inKernel++
		}
		got, _, err := client.Exchange(q, server)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got.Truncated {
			// Too large for UDP: the whole reply comes over TCP.
			if reply(q).Len() <= MaxMessage {
				t.Errorf("%s: cut short, but it fits in %d bytes", what, MaxMessage)
			}
			truncated++
			if got, _, err = (&dns.Client{Net: "tcp"}).Exchange(q, server); err != nil {
				t.Fatalf("%s over TCP: %v", what, err)
			}
			overTCP++
		}
		if want := reply(q); fold(got) != fold(want) {
			t.Errorf("%s:\ngot  %s\nwant %s", what, fold(got), fold(want))
		}
		if opt := got.IsEdns0(); (opt != nil) != edns || edns && (opt.Do() != q.IsEdns0().Do() || opt.UDPSize() != UDPSize) {
			t.Errorf("%s: EDNS in the query %v, in the reply: %v", what, edns, opt)
		}
	}
	k := objs.Served.Load()
	if n := k[Exact] + k[Self] + k[Below] + k[Wild]; n != inKernel || k[Exact] == 0 || k[Self] == 0 || k[Below] == 0 || k[Wild] == 0 {
		t.Errorf("the kernel answered %d queries %v, want %d and some of every kind", n, k, inKernel)
	}
	if n := slow.Load() - inUserland; n != uint64(len(questions()))-inKernel+overTCP {
		t.Errorf("userland answered %d queries, want %d", n, uint64(len(questions()))-inKernel+overTCP)
	}
	if truncated == 0 {
		t.Error("no reply was too large for UDP")
	}

	// A version of EDNS this server does not speak.
	q := query("example.org.", dns.TypeA)
	q.SetEdns0(4096, false)
	q.IsEdns0().SetVersion(1)
	if got, _, err := client.Exchange(q, server); err != nil || got.Rcode != dns.RcodeBadVers || len(got.Answer) != 0 {
		t.Errorf("EDNS version 1: %v, %v", got, err)
	}
}
