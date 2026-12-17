//go:build !bpf || native

package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/miekg/dns"
)

// A zone is the records of one zone file, by owner name in canonical form
// and then by type.
type zone struct {
	apex  string
	soa   *dns.SOA
	rrs   map[string]map[uint16][]dns.RR
	nodes map[string]bool // the names that exist, see load
}

// zones is every zone served, by apex.
var zones = map[string]*zone{}

// load reads a zone file.
func load(file string) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	z := &zone{rrs: map[string]map[uint16][]dns.RR{}, nodes: map[string]bool{}}
	zp := dns.NewZoneParser(f, ".", file)
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		name := dns.CanonicalName(rr.Header().Name)
		if soa, ok := rr.(*dns.SOA); ok {
			if z.soa != nil {
				return fmt.Errorf("%s: more than one SOA record", file)
			}
			z.soa, z.apex = soa, name
		}
		if z.rrs[name] == nil {
			z.rrs[name] = map[uint16][]dns.RR{}
		}
		t := rr.Header().Rrtype
		z.rrs[name][t] = append(z.rrs[name][t], rr)
	}
	if err := zp.Err(); err != nil {
		return err
	}
	if z.soa == nil {
		return fmt.Errorf("%s: no SOA record", file)
	}
	// A name exists if it has records, or if a name below it has: an
	// empty non-terminal. Names below a delegation are not this zone's;
	// records there are glue, kept in rrs for referrals.
	for name := range z.rrs {
		if !dns.IsSubDomain(z.apex, name) {
			return fmt.Errorf("%s: %s is not in zone %s", file, name, z.apex)
		}
		if cut := z.cut(name); cut != "" && cut != name {
			continue
		}
		for n := name; ; {
			z.nodes[n] = true
			if n == z.apex {
				break
			}
			n = parent(n)
		}
	}
	zones[z.apex] = z
	return nil
}

// parent returns name without its first label.
func parent(name string) string {
	i, end := dns.NextLabel(name, 0)
	if end {
		return "."
	}
	return name[i:]
}

// zoneOf returns the zone a name is in: the one with the longest apex that
// the name is at or below.
func zoneOf(name string) *zone {
	for n := name; ; n = parent(n) {
		if z := zones[n]; z != nil {
			return z
		}
		if n == "." {
			return nil
		}
	}
}

// cut returns the delegation that name is at or below: the name closest to
// the apex, the apex itself excepted, that has NS records. It returns "" if
// there is none.
func (z *zone) cut(name string) string {
	found := ""
	for n := name; n != z.apex && n != "."; n = parent(n) {
		if z.rrs[n][dns.TypeNS] != nil {
			found = n
		}
	}
	return found
}

// negative returns the SOA record as it goes in a reply that says "no": its
// TTL is how long that may be remembered.
func (z *zone) negative() dns.RR {
	soa := dns.Copy(z.soa).(*dns.SOA)
	soa.Hdr.Ttl = min(soa.Hdr.Ttl, soa.Minttl)
	return soa
}

// as returns copies of rrs with name as their owner.
func as(rrs []dns.RR, name string) []dns.RR {
	out := make([]dns.RR, len(rrs))
	for i, rr := range rrs {
		out[i] = dns.Copy(rr)
		out[i].Header().Name = name
	}
	return out
}

// reply makes the reply to a query. Everything this server knows about DNS
// is in here and in the functions it calls; what the kernel sends was made
// by it too.
func reply(r *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(r)
	m.RecursionAvailable = false
	switch {
	case r.Opcode != dns.OpcodeQuery:
		m.Rcode = dns.RcodeNotImplemented
		return m
	case len(r.Question) != 1:
		m.Rcode = dns.RcodeFormatError
		return m
	}
	q := r.Question[0]
	name := dns.CanonicalName(q.Name)
	z := zoneOf(name)
	if z == nil || q.Qclass != dns.ClassINET {
		m.Rcode = dns.RcodeRefused // not a zone of ours
		return m
	}
	z.answer(m, q.Name, q.Qtype, 0)
	return m
}

// answer adds what the zone has for a name and type to m. asked is the name
// with the capitals of the query, for the owner names in the reply.
func (z *zone) answer(m *dns.Msg, asked string, qtype uint16, depth int) {
	name := dns.CanonicalName(asked)

	// At or below a delegation: say who to ask. The DS record of the
	// delegation is the exception, as it belongs to this side.
	if cut := z.cut(name); cut != "" && !(cut == name && qtype == dns.TypeDS) {
		if depth > 0 {
			return // the target of a CNAME: the client asks there itself
		}
		m.Ns = z.rrs[cut][dns.TypeNS]
		z.addresses(m, m.Ns)
		return
	}
	m.Authoritative = true

	sets := z.rrs[name]
	if !z.nodes[name] {
		// The name does not exist. A wildcard at the closest name that
		// does covers it.
		encloser := parent(name)
		for !z.nodes[encloser] {
			encloser = parent(encloser)
		}
		if sets = z.rrs["*."+strings.TrimPrefix(encloser, ".")]; sets == nil {
			m.Rcode = dns.RcodeNameError
			m.Ns = []dns.RR{z.negative()}
			return
		}
	}

	if cname := sets[dns.TypeCNAME]; cname != nil && qtype != dns.TypeCNAME && qtype != dns.TypeANY {
		// An alias: the reply continues with the name it points to, as
		// far as that is in a zone of ours.
		m.Answer = append(m.Answer, as(cname, asked)...)
		target := cname[0].(*dns.CNAME).Target
		if tz := zoneOf(dns.CanonicalName(target)); tz != nil && depth < 8 {
			tz.answer(m, target, qtype, depth+1)
		}
		return
	}
	var found []dns.RR
	if qtype == dns.TypeANY {
		for _, rrs := range sets {
			found = append(found, rrs...)
		}
	} else {
		found = sets[qtype]
	}
	if found == nil {
		m.Ns = []dns.RR{z.negative()} // the name is there, the type is not
		return
	}
	m.Answer = append(m.Answer, as(found, asked)...)
	z.addresses(m, found)
}

// addresses adds, as additional records, the addresses the zone has for the
// names that rrs point to: the name servers of a delegation, a mail server.
func (z *zone) addresses(m *dns.Msg, rrs []dns.RR) {
	for _, rr := range rrs {
		var target string
		switch rr := rr.(type) {
		case *dns.NS:
			target = rr.Ns
		case *dns.MX:
			target = rr.Mx
		case *dns.SRV:
			target = rr.Target
		default:
			continue
		}
		sets := z.rrs[dns.CanonicalName(target)]
		m.Extra = append(m.Extra, sets[dns.TypeA]...)
		m.Extra = append(m.Extra, sets[dns.TypeAAAA]...)
	}
}
