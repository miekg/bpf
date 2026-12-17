//go:build !bpf || native

package main

import (
	"fmt"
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

// folded is show without regard to the case of names: a name in a reply that
// points back into the question is spelled the way the client spelled it.
func folded(m *dns.Msg) string { return render(m, true) }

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

// An exchange is one query, and how to ask it.
type exchange struct {
	q    *dns.Msg
	what string
	edns bool // with an OPT record
}

// exchanges is questions, a third of them with EDNS, with and without the
// "DNSSEC OK" flag, and with room for 4096, 1232 and 600 bytes.
func exchanges() (xs []exchange) {
	for i, q := range questions() {
		x := exchange{q: q, what: fmt.Sprintf("%s %s", q.Question[0].Name, dns.TypeToString[q.Question[0].Qtype])}
		if i%3 == 0 {
			x.edns = true
			q.SetEdns0([]uint16{4096, 1232, 600}[i/3%3], i%2 == 0)
			x.what += fmt.Sprintf(" with EDNS, %d bytes", q.IsEdns0().UDPSize())
		}
		xs = append(xs, x)
	}
	return xs
}

// room is the size of the reply the client of x takes.
func (x exchange) room() int {
	if !x.edns {
		return MaxMessage
	}
	return min(max(int(x.q.IsEdns0().UDPSize()), MaxMessage), UDPSize)
}

// check compares the reply got to x over UDP with what reply says. It
// reports whether the reply was "truncated": then the client would ask
// again over TCP, which is not the kernel's.
func check(t *testing.T, x exchange, got *dns.Msg) (truncated bool) {
	t.Helper()
	want := reply(x.q)
	if got.Id != x.q.Id || !got.Response || got.Opcode != x.q.Opcode || len(got.Question) != 1 || got.Question[0] != x.q.Question[0] {
		t.Errorf("%s: the reply is not to this query: %v", x.what, got)
		return false
	}
	if got.RecursionDesired != x.q.RecursionDesired || got.RecursionAvailable {
		t.Errorf("%s: rd %v, ra %v", x.what, got.RecursionDesired, got.RecursionAvailable)
	}
	if opt := got.IsEdns0(); (opt != nil) != x.edns || x.edns && (opt.Do() != x.q.IsEdns0().Do() || opt.UDPSize() != UDPSize || opt.Version() != 0) {
		t.Errorf("%s: EDNS in the reply: %v", x.what, opt)
	}
	if got.Truncated {
		if len(got.Answer)+len(got.Ns) != 0 || got.Rcode != dns.RcodeSuccess || got.Authoritative {
			t.Errorf("%s: truncated, with %s", x.what, show(got))
		}
		return true
	}
	if folded(got) != folded(want) {
		t.Errorf("%s:\ngot  %s\nwant %s", x.what, folded(got), folded(want))
	}
	return false
}

// size is the length of a reply as the kernel sends it, at most: without
// names pointing back at earlier ones, and with an OPT record.
func size(m *dns.Msg) int {
	m = m.Copy()
	m.Compress = false
	return m.Len() + 11
}

// oddities are queries that are wrong in some way, and the result each
// gets.
func oddities() (xs []exchange, rcodes []int) {
	add := func(what string, rcode int, change func(m *dns.Msg)) {
		m := query("example.org.", dns.TypeA)
		change(m)
		xs = append(xs, exchange{q: m, what: what, edns: m.IsEdns0() != nil})
		rcodes = append(rcodes, rcode)
	}
	add("class CH", dns.RcodeRefused, func(m *dns.Msg) { m.Question[0].Qclass = dns.ClassCHAOS })
	add("a NOTIFY", dns.RcodeNotImplemented, func(m *dns.Msg) { m.Opcode = dns.OpcodeNotify })
	add("an UPDATE", dns.RcodeNotImplemented, func(m *dns.Msg) { m.Opcode = dns.OpcodeUpdate })
	add("a query with an answer", dns.RcodeFormatError, func(m *dns.Msg) {
		rr, _ := dns.NewRR("example.org. 300 IN A 192.0.2.1")
		m.Answer = []dns.RR{rr}
	})
	add("EDNS version 1", dns.RcodeBadVers, func(m *dns.Msg) {
		m.SetEdns0(4096, false)
		m.IsEdns0().SetVersion(1)
	})
	add("EDNS with a cookie", dns.RcodeSuccess, func(m *dns.Msg) {
		m.SetEdns0(4096, true)
		opt := m.IsEdns0()
		opt.Option = append(opt.Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0123456789abcdef"})
	})
	add("a name outside the zones", dns.RcodeRefused, func(m *dns.Msg) { m.Question[0].Name = "www.example.net." })
	add("a name outside the zones, with EDNS", dns.RcodeRefused, func(m *dns.Msg) {
		m.Question[0].Name = "Example.COM."
		m.SetEdns0(1232, true)
	})
	return xs, rcodes
}
