//go:build bpf

package main

import (
	"encoding/binary"
	"sync/atomic"
	"unsafe"

	"github.com/miekg/bpf"
)

var (
	answers = make(map[Question]*Answer, 16384)

	//bpf:lpm
	nodes = make(map[NodeKey]*Node, 16384)

	// Room to work in: the keys are too large for the stack.
	//
	//bpf:array
	//bpf:percpu
	work = make(map[uint32]*scratch, 1)

	port uint16 = 53 // the UDP port to serve on

	// What was done with the queries: see Exact and the others.
	served [Outcomes]uint64
)

// The header of a DNS message, as it is on the wire. Fields of more than one
// byte are in network byte order.
type dnshdr struct {
	id             uint16
	flags, rcode   uint8
	qd, an, ns, ar uint16
}

const (
	dnsLen  = 12
	optLen  = 11 // an OPT record without options
	typeOPT = 41
	classIN = 1
)

// serve answers DNS queries from the maps, without the packet ever reaching
// the network stack. Every query that arrives whole in one UDP packet gets
// its reply here: the records, or the reason there are none.
//
// What is left for the server in userland is TCP, which a client turns to
// when serve tells it that the reply is too large for UDP, and the odd
// packet that is cut in pieces or carries IP options.
//
//bpf:xdp
func serve(ctx *bpf.XDP) uint32 {
	p := ctx.Packet()

	// IPv4 without options and not a fragment, or IPv6 without extension
	// headers, with room for the shortest query, for ".", after UDP.
	udpOff, v6 := p.UDP(dnsLen + 5)
	if udpOff == 0 {
		return bpf.XDPPass
	}
	dnsOff := udpOff + bpf.UDPLen
	nameOff := dnsOff + dnsLen // the question follows the DNS header

	udp := (*bpf.UDP)(unsafe.Pointer(&p[udpOff]))
	dns := (*dnshdr)(unsafe.Pointer(&p[dnsOff]))
	if udp.Dport != bpf.Htons(port) {
		return bpf.XDPPass
	}

	// From here on the packet is for this server, and does not go up. It
	// is answered, or dropped if it has no question to answer: a reply
	// that strayed here, or something that is not DNS.
	s := work[0]
	if s == nil || dns.flags&0x80 != 0 || dns.qd != bpf.Htons(1) {
		atomic.AddUint64(&served[Dropped], 1)
		return bpf.XDPDrop
	}
	// What is needed of the query later is kept in s, not in variables:
	// the stack of a BPF program is small, and this function fills it.
	s.why = whyNot
	s.opcode = dns.flags & 0x78
	s.rd = dns.flags & 0x01 // "recursion desired" is copied to the reply
	s.ext = 0
	if s.opcode != 0 {
		s.why = whyNotImp
	} else if dns.an != 0 || dns.ns != 0 {
		s.why = whyFormErr
	}
	additional := dns.ar

	s.q = Question{}
	s.starts = [4]uint64{}
	n := parse(p[nameOff:], s)
	if n <= 0 || n > MaxQuestion-4 {
		atomic.AddUint64(&served[Dropped], 1)
		return bpf.XDPDrop
	}
	end := nameOff + n + 4 // where the question ends
	if end > len(p) {
		atomic.AddUint64(&served[Dropped], 1)
		return bpf.XDPDrop
	}
	for i := 0; i < 4; i++ { // type and class
		s.q[n+i] = p[nameOff+n+i]
	}
	if s.why == whyNot && binary.BigEndian.Uint16(p[nameOff+n+2:]) != classIN {
		s.why = whyRefused
	}

	// EDNS: the query says how large a reply it can take, and wants an
	// OPT record in the reply. It is the first record after the question:
	// the root name, type OPT, the size the client can take, an extended
	// result code, the version, flags, and options, which this server
	// has no use for and leaves alone.
	edns, do := false, false
	limit := MaxMessage
	if additional != 0 {
		opt := p[end:]
		if len(opt) >= optLen && opt[0] == 0 && binary.BigEndian.Uint16(opt[1:]) == typeOPT {
			edns = true
			do = opt[7]&0x80 != 0
			limit = min(max(int(binary.BigEndian.Uint16(opt[3:])), MaxMessage), UDPSize)
			if s.why == whyNot && opt[6] != 0 {
				s.why = whyBadVers
			}
		}
	}
	optN := 0
	if edns {
		optN = optLen
	}

	// Find the reply: the rest of the header, and what follows the
	// question.
	//
	// Whether all is well so far is read from s once, here. To the
	// verifier every read of s.why is a number it knows nothing about,
	// and if what follows asked s each time, it would also check the
	// case where the answers differ: a size that was found too large,
	// and is used all the same.
	head, data := s.plain.Head[:], s.plain.Data[:]
	size, found := 0, Exact
	ok := s.why == whyNot
	if ok {
		if a := answers[s.q]; a != nil {
			// A question the zones have records for.
			head, data, size = a.Head[:], a.Data[:], int(a.Len)
		} else {
			// The closest name that exists: the name itself, or one it
			// is below.
			s.rev = NodeKey{}
			s.rev.Bits = uint32(8 * n)
			reverse(s, n)
			node := nodes[s.rev]
			if node == nil {
				s.why, ok = whyRefused, false // not in any of the zones
			} else {
				m := int(node.NameLen)
				cut := n - m // the labels in front of that name
				if m == n {
					head, data, size, found = node.Self.Head[:], node.Self.Data[:], int(node.Self.Len), Self
				} else if m > n || s.starts[(cut>>6)&3]>>(cut&63)&1 == 0 {
					// The name found does not end the name asked for at
					// the start of a label: "b.org" is not above
					// "a\001b.org", where \001b is part of a label. Which
					// name is above it cannot be told from here. Such
					// names are rare enough to leave to userland.
					s.why, ok = whyTruncated, false
				} else {
					head, data, size, found = node.Below.Head[:], node.Below.Data[:], int(node.Below.Len), Below
					if node.Wild {
						// The same question about "*" in place of the
						// labels that do not exist.
						s.w = Question{}
						s.w[0], s.w[1] = 1, '*'
						bpf.Move(s.w[2:], s.q[cut:n+4])
						if a := answers[s.w]; a != nil {
							head, data, size, found = a.Head[:], a.Data[:], int(a.Len), Wild
						}
					}
				}
			}
		}
	}

	// The reply is the query up to the end of the question, followed by
	// the data, and an OPT record if the query had one. If that is more
	// than the client takes, or than there is room for, the client gets
	// to hear that there is more, and comes back over TCP.
	if ok {
		if size > len(data) || end+size+optN-dnsOff > limit { // the first also when size is TooLarge
			s.why, ok = whyTruncated, false
		} else if ctx.AdjustTail(end+size+optN-len(p)) != 0 {
			s.why, ok = whyTruncated, false
		}
	}
	if !ok {
		// Only a result. This is never longer than the query was.
		if ctx.AdjustTail(end+optN-len(p)) != 0 {
			atomic.AddUint64(&served[Dropped], 1)
			return bpf.XDPDrop
		}
		s.plain.Head = [10]byte{}
		s.plain.Head[0] = 0x80 | s.opcode // a reply
		s.plain.Head[3] = 1               // with the one question
		found = Failed
		switch s.why {
		case whyFormErr:
			s.plain.Head[1] = 1
		case whyNotImp:
			s.plain.Head[1] = 4
		case whyRefused:
			s.plain.Head[1] = 5
			found = Refused
		case whyBadVers:
			s.ext = 1 // result 16: 1 in the OPT record and 0 in the header
		default:
			s.plain.Head[0] = 0x80 | 0x02 // truncated
			found = Truncated
		}
		head, data, size = s.plain.Head[:], s.plain.Data[:], 0
	}
	total := end + size + optN
	p = ctx.Packet() // the old slice, and the headers in it, are gone

	copy(p[dnsOff+2:dnsOff+dnsLen], head)
	p[dnsOff+2] |= s.rd
	bpf.Move(p[end:], data[:size])
	p = ctx.Packet() // the verifier's view of the packet depends on the size; start afresh
	if edns {
		opt := p[total-optLen:]
		opt[0] = 0
		binary.BigEndian.PutUint16(opt[1:], typeOPT)
		binary.BigEndian.PutUint16(opt[3:], UDPSize)
		opt[5], opt[6], opt[7], opt[8] = s.ext, 0, 0, 0
		if do {
			opt[7] = 0x80
		}
		binary.BigEndian.PutUint16(opt[9:], 0)
		ar := p[dnsOff+10:]
		binary.BigEndian.PutUint16(ar, binary.BigEndian.Uint16(ar)+1)
	}

	// Send it back where it came from.
	p.ReplyUDP(udpOff, v6)
	atomic.AddUint64(&served[found&7], 1)
	return bpf.XDPTx
}

// parse copies the name at the start of p to s.q, in lower case, and notes
// where its labels start. It returns the length of the name, or 0 if there
// is none that makes sense.
//
// A name is a series of labels, each a length byte followed by that many
// bytes, ending with the empty label.
func parse(p []byte, s *scratch) int {
	left := 0 // bytes left in the current label
	for i := range min(len(p), MaxQuestion-4) {
		c := p[i]
		if left > 0 {
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			s.q[i] = c
			left--
			continue
		}
		if c > 63 { // a compression pointer has no place in a question
			return 0
		}
		s.q[i] = c
		s.starts[i>>6] |= 1 << (i & 63)
		left = int(c)
		if c == 0 {
			return i + 1
		}
	}
	return 0 // no end found
}

// reverse writes the name in s.q, of n bytes, backwards to s.rev, eight
// bytes at a time: read one way round and written the other.
func reverse(s *scratch, n int) {
	if n < 0 || n > 255 {
		return
	}
	src, dst := s.q[:n], s.rev.Name[:n]
	m := n / 8
	for i := range m {
		binary.LittleEndian.PutUint64(dst[8*i:], binary.BigEndian.Uint64(src[n-8-8*i:]))
	}
	for k := 0; k < 8 && 8*m+k < n; k++ { // the last few bytes
		dst[8*m+k] = src[n-1-8*m-k]
	}
}
