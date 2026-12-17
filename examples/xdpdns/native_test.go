//go:build bpf && native

package main

// The kernel side as plain Go:
//
//	go test -tags 'bpf native'
//
// compiles probe.go with the Go compiler, next to the code that fills the
// maps, and has serve answer packets made here. What this cannot tell is
// whether the kernel's verifier accepts the program; TestKernel, without the
// tags, loads it for real.

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/miekg/bpf/bpf"
	"github.com/miekg/dns"
)

// native puts replies in the maps of probe.go, which are Go maps here.
type native struct{ stored []NodeKey }

func (n *native) answer(q Question, a Answer) error { answers[q] = &a; return nil }
func (n *native) node(k NodeKey, v Node) error {
	nodes[k] = &v
	n.stored = append(n.stored, k)
	return nil
}

// closest does for one name what the kernel's trie does for all: it makes
// the lookup of the name find the entry with the longest name that ends it.
func (n *native) closest(name string) {
	w := bytes.ToLower(wire(name))
	key := NodeKey{Bits: uint32(8 * len(w))}
	for i, c := range w {
		key.Name[len(w)-1-i] = c
	}
	best := -1
	for i, k := range n.stored {
		l := int(k.Bits / 8)
		if l <= len(w) && bytes.Equal(k.Name[:l], key.Name[:l]) && (best < 0 || k.Bits > n.stored[best].Bits) {
			best = i
		}
	}
	if best >= 0 && n.stored[best] != key {
		nodes[key] = nodes[n.stored[best]]
	}
}

func sum(b []byte) (s uint32) {
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	return s
}

func checksum(s uint32) uint16 {
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

var (
	macs = []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2} // to, from
	ip4s = []byte{198, 51, 100, 7, 192, 0, 2, 53}     // from, to
	ip6s = append(append([]byte{0x20, 0x01, 0x0d, 0xb8, 15: 7}, 0x20, 0x01, 0x0d, 0xb8), make([]byte, 11)...)
)

func init() { ip6s = append(ip6s, 0x53) }

// packet wraps a DNS message in UDP, IP and Ethernet.
func packet(msg []byte, v6 bool, sport uint16) []byte {
	udp := make([]byte, 8, 8+len(msg))
	binary.BigEndian.PutUint16(udp[0:], sport)
	binary.BigEndian.PutUint16(udp[2:], 53)
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(msg)))
	udp = append(udp, msg...)
	pkt := append([]byte(nil), macs...)
	if v6 {
		pkt = append(pkt, 0x86, 0xdd, 0x60, 0, 0, 0, byte(len(udp)>>8), byte(len(udp)), 17, 61)
		pkt = append(pkt, ip6s...)
	} else {
		pkt = append(pkt, 0x08, 0x00, 0x45, 0, 0, 0, 0x12, 0x34, 0, 0, 61, 17, 0, 0)
		binary.BigEndian.PutUint16(pkt[16:], uint16(20+len(udp)))
		pkt = append(pkt, ip4s...)
		binary.BigEndian.PutUint16(pkt[24:], checksum(sum(pkt[14:34])))
	}
	return append(pkt, udp...)
}

// unwrap checks everything around the DNS message in a reply to the query
// in, and returns the message.
func unwrap(t *testing.T, what string, in, out []byte, v6 bool) []byte {
	t.Helper()
	if !bytes.Equal(out[0:6], in[6:12]) || !bytes.Equal(out[6:12], in[0:6]) || !bytes.Equal(out[12:14], in[12:14]) {
		t.Fatalf("%s: Ethernet header % x", what, out[:14])
	}
	udp, pseudo := 34, uint32(0)
	if v6 {
		udp = 54
		if !bytes.Equal(out[22:38], in[38:54]) || !bytes.Equal(out[38:54], in[22:38]) {
			t.Fatalf("%s: IPv6 addresses % x", what, out[22:54])
		}
		if n := int(binary.BigEndian.Uint16(out[18:])); n != len(out)-54 || out[20] != 17 || out[14] != 0x60 {
			t.Fatalf("%s: IPv6 header % x for %d bytes", what, out[14:22], len(out)-54)
		}
		pseudo = sum(out[22:54])
	} else {
		if !bytes.Equal(out[26:30], in[30:34]) || !bytes.Equal(out[30:34], in[26:30]) {
			t.Fatalf("%s: IPv4 addresses % x", what, out[26:34])
		}
		if n := int(binary.BigEndian.Uint16(out[16:])); n != len(out)-14 || out[14] != 0x45 || out[23] != 17 {
			t.Fatalf("%s: IPv4 header % x for %d bytes", what, out[14:34], len(out)-14)
		}
		if c := checksum(sum(out[14:34])); c != 0 {
			t.Fatalf("%s: IPv4 header checksum is off by %#x", what, c)
		}
		pseudo = sum(out[26:34])
	}
	if !bytes.Equal(out[udp:udp+2], in[udp+2:udp+4]) || !bytes.Equal(out[udp+2:udp+4], in[udp:udp+2]) {
		t.Fatalf("%s: UDP ports % x", what, out[udp:udp+4])
	}
	if n := int(binary.BigEndian.Uint16(out[udp+4:])); n != len(out)-udp {
		t.Fatalf("%s: UDP length %d for %d bytes", what, n, len(out)-udp)
	}
	if binary.BigEndian.Uint16(out[udp+6:]) == 0 {
		t.Fatalf("%s: no UDP checksum", what)
	}
	if c := checksum(pseudo + 17 + uint32(len(out)-udp) + sum(out[udp:])); c != 0 {
		t.Fatalf("%s: UDP checksum is off by %#x", what, c)
	}
	return out[udp+8:]
}

// ask has serve answer a DNS message. It returns the reply, or nil if serve
// dropped the query.
func ask(t *testing.T, what string, msg []byte, v6 bool) []byte {
	t.Helper()
	in := packet(msg, v6, uint16(40000+len(msg)))
	ctx := bpf.NewXDP(in)
	switch action := serve(ctx); action {
	case bpf.XDPTx:
		return unwrap(t, what, in, ctx.Packet(), v6)
	case bpf.XDPDrop:
		return nil
	default:
		t.Fatalf("%s: serve returned %d: a query must be answered or dropped, never passed on", what, action)
		return nil
	}
}

func exchangeNative(t *testing.T, tab *native, x exchange, v6 bool) *dns.Msg {
	t.Helper()
	tab.closest(x.q.Question[0].Name)
	msg, err := x.q.Pack()
	if err != nil {
		t.Fatalf("%s: %v", x.what, err)
	}
	out := ask(t, x.what, msg, v6)
	if out == nil {
		t.Fatalf("%s: dropped", x.what)
	}
	got := new(dns.Msg)
	if err := got.Unpack(out); err != nil {
		t.Fatalf("%s: the reply does not parse: %v\n% x", x.what, err, out)
	}
	return got
}

func TestNative(t *testing.T) {
	tab := new(native)
	names, replies, err := fill(tab)
	if err != nil {
		t.Fatal(err)
	}
	if names != len(nodes) || replies != len(answers) || names < 15 {
		t.Fatalf("%d names and %d replies, in maps of %d and %d", names, replies, len(nodes), len(answers))
	}
	work[0] = new(scratch)
	const tailroom = 256 // of a bpf.NewXDP packet: a reply cannot grow more

	truncated := 0
	for i, x := range exchanges() {
		v6 := i%2 == 1
		got := exchangeNative(t, tab, x, v6)
		if check(t, x, got) {
			truncated++
			want := reply(x.q)
			if n := size(want); n <= x.room() && n-x.q.Len() <= tailroom {
				t.Errorf("%s: truncated, but at most %d bytes fit in %d", x.what, n, x.room())
			}
		}
	}
	if truncated == 0 {
		t.Error("no reply was too large")
	}

	odd, rcodes := oddities()
	for i, x := range odd {
		got := exchangeNative(t, tab, x, i%2 == 0)
		if got.Rcode != rcodes[i] {
			t.Errorf("%s: %s, want %s", x.what, dns.RcodeToString[got.Rcode], dns.RcodeToString[rcodes[i]])
		}
		if rcodes[i] == dns.RcodeSuccess {
			check(t, x, got)
		} else if len(got.Answer)+len(got.Ns) != 0 || got.Opcode != x.q.Opcode || got.Question[0] != x.q.Question[0] || (got.IsEdns0() != nil) != x.edns {
			t.Errorf("%s: %v", x.what, got)
		}
	}

	// A label with a byte in it that makes the end of the name look like a
	// name that exists. The kernel cannot tell what is above it, and
	// leaves it to TCP.
	x := exchange{q: query(`x\007example.org.`, dns.TypeA), what: "a name that only looks like it is below one that exists"}
	if got := exchangeNative(t, tab, x, false); !got.Truncated {
		t.Errorf("%s: %v", x.what, got)
	}

	// What has no question is dropped.
	before := served
	q, _ := query("example.org.", dns.TypeA).Pack()
	for what, change := range map[string]func(m []byte) []byte{
		"a reply":                  func(m []byte) []byte { m[2] |= 0x80; return m },
		"no question":              func(m []byte) []byte { m[5] = 0; return m },
		"two questions":            func(m []byte) []byte { m[5] = 2; return m },
		"a name that does not end": func(m []byte) []byte { return m[:len(m)-6] },
		"a question cut short":     func(m []byte) []byte { return m[:len(m)-2] },
		"a pointer in the name":    func(m []byte) []byte { m[12] = 0xc0; return m },
	} {
		if out := ask(t, what, change(bytes.Clone(q)), false); out != nil {
			t.Errorf("%s was answered: % x", what, out)
		}
	}
	t.Logf("%d exchanges, %d truncated; counters %v", len(exchanges()), truncated, before)
	if n := served[Dropped] - before[Dropped]; n != 6 {
		t.Errorf("%d queries counted as dropped, want 6", n)
	}
	for i, n := range before {
		if n == 0 && i != Dropped {
			t.Errorf("counter %d is zero: %v", i, before)
		}
	}

	// Not for this server: passed on.
	other := packet(q, false, 4000)
	other[14+20+3] = 54
	if action := serve(bpf.NewXDP(other)); action != bpf.XDPPass {
		t.Errorf("a packet for port 54: %d", action)
	}
}
