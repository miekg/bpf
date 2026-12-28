//go:build !bpf || native

package main

import (
	"encoding/binary"
	"fmt"
	"slices"
	"sort"
	"strings"

	dnsv2 "codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"github.com/miekg/dns"
)

// The kernel side answers from two maps, described in types.go. The code
// here fills them, by asking reply for every reply that can be worked out
// in advance.

// tables is where the replies go: the kernel's maps, or a test.
type tables interface {
	answer(q Question, a Answer) error
	node(k NodeKey, n Node) error
}

// typeNone is a type no zone has records of, to ask for the reply to "a
// type this name does not have".
const typeNone = 65280

// missing is a label no zone has, to ask for the reply to "a name that does
// not exist".
const missing = "xdpdns-does-not-exist"

// wire returns a name as it is in a packet.
func wire(name string) []byte {
	m := new(dnsv2.Msg)
	m.Question = []dnsv2.RR{&dnsv2.A{Hdr: dnsv2.Header{Name: dnsutil.Fqdn(name), Class: dnsv2.ClassINET}}}
	if err := m.Pack(); err != nil {
		panic(fmt.Sprintf("%s: %v", name, err))
	}
	// 12-byte header, then the name, then 2 bytes type + 2 bytes class
	return slices.Clone(m.Data[12 : len(m.Data)-4]), nil
}

func question(name string, qtype uint16) (q Question) {
	n := copy(q[:], wire(name))
	binary.BigEndian.PutUint16(q[n:], qtype)
	binary.BigEndian.PutUint16(q[n+2:], dns.ClassINET)
	return q
}

func query(name string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.RecursionDesired = false // the kernel copies that bit from the query
	return m
}

// exact is the reply to a question as answers stores it: packed as usual,
// with names in it pointing back at earlier ones. That only works for the
// question it was made for, which has the same length in every query.
func exact(m *dns.Msg) (a Answer) {
	m.Compress = true
	buf, err := m.Pack()
	end := 12 + len(wire(m.Question[0].Name)) + 4 // the header and the question
	if err != nil || len(buf) > UDPSize || len(buf)-end > MaxData {
		a.Len = TooLarge // the kernel says "truncated", and TCP is userland's
		return a
	}
	copy(a.Head[:], buf[2:12])
	a.Len = uint16(copy(a.Data[:], buf[end:]))
	return a
}

// flat is a reply for use behind questions of any length. The only pointer
// in it is the one to the name in the question, which is at the same place
// in every DNS message; all other names are written out.
func flat(m *dns.Msg) (head [10]byte, data []byte, ok bool) {
	asked := dns.CanonicalName(m.Question[0].Name)
	buf := make([]byte, 4096)
	for _, section := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range section {
			rr = dns.Copy(rr)
			pointer := dns.CanonicalName(rr.Header().Name) == asked
			if pointer {
				rr.Header().Name = "." // one byte, replaced below
			}
			n, err := dns.PackRR(rr, buf, 0, nil, false)
			if err != nil {
				return head, nil, false
			}
			if pointer {
				data = append(data, 0xc0, 12)
				data = append(data, buf[1:n]...)
			} else {
				data = append(data, buf[:n]...)
			}
		}
	}
	empty := &dns.Msg{MsgHdr: m.MsgHdr, Question: m.Question}
	hdr, err := empty.Pack()
	if err != nil {
		return head, nil, false
	}
	copy(head[:], hdr[2:12])
	binary.BigEndian.PutUint16(head[4:], uint16(len(m.Answer)))
	binary.BigEndian.PutUint16(head[6:], uint16(len(m.Ns)))
	binary.BigEndian.PutUint16(head[8:], uint16(len(m.Extra)))
	return head, data, true
}

func small(m *dns.Msg) (s Small) {
	head, data, ok := flat(m)
	if !ok || len(data) > MaxSmall {
		s.Len = TooLarge
		return s
	}
	s.Head = head
	s.Len = uint16(copy(s.Data[:], data))
	return s
}

// fill puts the replies for every zone in t. It returns how many names and
// replies that were.
func fill(t tables) (names, replies int, err error) {
	// The types that occur anywhere: what an alias may be asked for.
	used := map[uint16]bool{dns.TypeA: true, dns.TypeAAAA: true}
	for _, z := range zones {
		for _, sets := range z.rrs {
			for qtype := range sets {
				used[qtype] = true
			}
		}
	}
	for _, z := range zones {
		for name := range z.nodes {
			names++
			sets := z.rrs[name]

			// Which types have a reply of their own. For the others the
			// kernel uses the reply in the node, made below.
			types := map[uint16]bool{dns.TypeANY: true}
			for qtype := range sets {
				types[qtype] = true
			}
			if sets[dns.TypeCNAME] != nil {
				for qtype := range used {
					types[qtype] = true // each continues differently
				}
			}
			switch {
			case z.cut(name) == name:
				types = map[uint16]bool{dns.TypeDS: true} // all else is a referral
			case strings.HasPrefix(name, "*."):
				types = nil // stored with the name above it, further down
			}
			for qtype := range types {
				if err := t.answer(question(name, qtype), exact(reply(query(name, qtype)))); err != nil {
					return names, replies, fmt.Errorf("%s %s: %w", name, dns.TypeToString[qtype], err)
				}
				replies++
			}

			// A wildcard below this name answers for the names below it
			// that do not exist. Its replies are stored under "*", and
			// have to do behind any of those names.
			below := missing + "." + name
			if name == "." {
				below = missing + "."
			}
			star := z.rrs["*."+name]
			if name == "." {
				star = z.rrs["*."]
			}
			if star != nil {
				types := map[uint16]bool{dns.TypeANY: true}
				for qtype := range star {
					types[qtype] = true
				}
				if star[dns.TypeCNAME] != nil {
					for qtype := range used {
						types[qtype] = true
					}
				}
				for qtype := range types {
					a := Answer{Len: TooLarge}
					if head, data, ok := flat(reply(query(below, qtype))); ok && len(data) <= MaxData {
						a.Head = head
						a.Len = uint16(copy(a.Data[:], data))
					}
					wild := "*." + name
					if name == "." {
						wild = "*."
					}
					if err := t.answer(question(wild, qtype), a); err != nil {
						return names, replies, fmt.Errorf("%s %s: %w", wild, dns.TypeToString[qtype], err)
					}
					replies++
				}
			}

			w := wire(name)
			key := NodeKey{Bits: uint32(8 * len(w))}
			for i, c := range w {
				key.Name[len(w)-1-i] = c
			}
			n := Node{
				NameLen: uint16(len(w)),
				Wild:    star != nil,
				Self:    small(reply(query(name, typeNone))),
				Below:   small(reply(query(below, typeNone))),
			}
			if err := t.node(key, n); err != nil {
				return names, replies, fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	return names, replies, nil
}

// sorted returns the names of the zones, for messages.
func sorted() []string {
	var names []string
	for apex := range zones {
		names = append(names, apex)
	}
	sort.Strings(names)
	return names
}
