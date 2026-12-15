//go:build bpf

package main

import (
	"encoding/binary"
	"math/bits"
	"sync/atomic"
	"unsafe"

	"github.com/miekg/bpf/bpf"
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

	// Queries answered here, by where the answer was found: see Exact
	// and the others.
	served [4]uint64
)

// The headers of a DNS query over UDP, as they are on the wire. Fields of
// more than one byte are in network byte order.
type (
	ethhdr struct {
		dst, src [6]byte
		proto    uint16
	}
	ip4hdr struct {
		verIHL, tos      uint8
		totLen, id, frag uint16
		ttl, proto       uint8
		check            uint16
		saddr, daddr     [4]byte
	}
	ip6hdr struct {
		flow         uint32 // version, traffic class, flow label
		payloadLen   uint16
		next, hops   uint8
		saddr, daddr [16]byte
	}
	udphdr struct {
		sport, dport, length, check uint16
	}
	dnshdr struct {
		id             uint16
		flags, rcode   uint8
		qd, an, ns, ar uint16
	}
)

const (
	ipOff    = 14 // after the Ethernet header
	ip4Len   = 20
	ip6Len   = 40
	udpLen   = 8
	dnsLen   = 12
	optLen   = 11 // an OPT record without options
	typeOPT  = 41
	classIN  = 1
	protoUDP = 17

	// The largest reply: headers, the longest question, the most data
	// and an OPT record.
	maxReply = ipOff + ip6Len + udpLen + dnsLen + MaxQuestion + MaxData + optLen
)

func htons(x uint16) uint16 { return bits.ReverseBytes16(x) }

// The kernel's number iterator: a loop over it is checked by the verifier
// without following every round. See parse.
type iterNum struct{ opaque uint64 }

//bpf:kfunc
func bpf_iter_num_new(it *iterNum, start, end int32) int32 { return 0 }

//bpf:kfunc
func bpf_iter_num_next(it *iterNum) *int32 { return nil }

//bpf:kfunc
func bpf_iter_num_destroy(it *iterNum) {}

// serve answers DNS queries from the maps, without the packet ever reaching
// the network stack. What it cannot answer it passes on, to the DNS server
// in userland.
//
//bpf:xdp
func serve(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	if len(pkt) < ipOff+ip4Len+udpLen+dnsLen+5 { // the shortest query: "."
		return bpf.XDPPass
	}

	// IPv4 without options and not a fragment, or IPv6 without extension
	// headers. In both, the addresses are the last thing in the header.
	eth := (*ethhdr)(unsafe.Pointer(&pkt[0]))
	v6 := false
	udpOff := ipOff + ip4Len
	switch eth.proto {
	case htons(0x0800):
		ip := (*ip4hdr)(unsafe.Pointer(&pkt[ipOff]))
		if ip.verIHL != 0x45 || ip.proto != protoUDP || ip.frag&htons(0x3fff) != 0 {
			return bpf.XDPPass
		}
	case htons(0x86dd):
		if len(pkt) < ipOff+ip6Len+udpLen+dnsLen+5 {
			return bpf.XDPPass
		}
		ip := (*ip6hdr)(unsafe.Pointer(&pkt[ipOff]))
		if ip.next != protoUDP {
			return bpf.XDPPass
		}
		v6 = true
		udpOff = ipOff + ip6Len
	default:
		return bpf.XDPPass
	}
	dnsOff := udpOff + udpLen
	nameOff := dnsOff + dnsLen // the question follows the DNS header

	// A standard query with one question and nothing else, except perhaps
	// one record in the additional section, which has to be EDNS's OPT.
	udp := (*udphdr)(unsafe.Pointer(&pkt[udpOff]))
	dns := (*dnshdr)(unsafe.Pointer(&pkt[dnsOff]))
	if udp.dport != htons(port) || dns.flags&0xf8 != 0 || dns.qd != htons(1) || dns.an != 0 || dns.ns != 0 {
		return bpf.XDPPass
	}
	rd := dns.flags & 0x01 // "recursion desired" is copied to the reply
	additional := dns.ar

	s := work[0]
	if s == nil {
		return bpf.XDPPass
	}
	s.q = Question{}
	s.starts = [4]uint64{}
	n := parse(pkt[nameOff:], s)
	if n <= 0 || n > MaxQuestion-4 {
		return bpf.XDPPass
	}
	end := nameOff + n + 4 // where the question ends
	if end > len(pkt) {
		return bpf.XDPPass
	}
	for i := 0; i < 4; i++ { // type and class
		s.q[n+i] = pkt[nameOff+n+i]
	}
	if binary.BigEndian.Uint16(pkt[nameOff+n+2:]) != classIN {
		return bpf.XDPPass
	}

	// EDNS: the query says how large a reply it can take, and wants an
	// OPT record in the reply.
	edns, do := false, false
	limit := MaxMessage
	switch additional {
	case 0:
	case htons(1):
		// The root name, type OPT, the size the client can take, an
		// extended result code, the version, flags, and options, which
		// this server has no use for.
		opt := pkt[end:]
		if len(opt) < optLen || opt[0] != 0 || binary.BigEndian.Uint16(opt[1:]) != typeOPT || opt[6] != 0 {
			return bpf.XDPPass // a later version of EDNS gets BADVERS, from userland
		}
		edns = true
		do = opt[7]&0x80 != 0
		limit = min(max(int(binary.BigEndian.Uint16(opt[3:])), MaxMessage), UDPSize)
	default:
		return bpf.XDPPass
	}

	// Find the reply: the rest of the header, and what follows the
	// question.
	var head, data []byte
	size, found := Pass, Exact
	if a := answers[s.q]; a != nil {
		// A question the zones have records for.
		head, data, size = a.Head[:], a.Data[:], int(a.Len)
	} else {
		// The closest name that exists: the name itself, or one it is
		// below.
		s.rev = NodeKey{}
		s.rev.Bits = uint32(8 * n)
		reverse(s, n)
		node := nodes[s.rev]
		if node == nil {
			return bpf.XDPPass // not in any of the zones
		}
		m := int(node.NameLen)
		cut := n - m // the labels in front of that name
		switch {
		case m == n:
			head, data, size, found = node.Self.Head[:], node.Self.Data[:], int(node.Self.Len), Self
		case m > n || s.starts[(cut>>6)&3]>>(cut&63)&1 == 0:
			// The name found must end the name asked for at the start
			// of a label: "b.org" is not above "a\001b.org", where \001b
			// is part of a label.
			return bpf.XDPPass
		default:
			head, data, size, found = node.Below.Head[:], node.Below.Data[:], int(node.Below.Len), Below
			if !node.Wild {
				break
			}
			// The same question about "*" in place of the labels that
			// do not exist.
			s.w = Question{}
			s.w[0], s.w[1] = 1, '*'
			move(s.w[2:], s.q[cut:n+4])
			if a := answers[s.w]; a != nil {
				head, data, size, found = a.Head[:], a.Data[:], int(a.Len), Wild
			}
		}
	}
	if size > len(data) { // also when size is Pass
		return bpf.XDPPass
	}

	// The reply is the query up to the end of the question, followed by
	// the data, and an OPT record if the query had one.
	total := end + size
	if edns {
		total += optLen
	}
	if total-dnsOff > limit {
		return bpf.XDPPass // userland says "truncated", and the client comes back over TCP
	}
	if ctx.AdjustTail(total-len(pkt)) != 0 {
		return bpf.XDPPass
	}
	pkt = ctx.Packet() // the old slice, and the headers in it, are gone

	copy(pkt[dnsOff+2:dnsOff+dnsLen], head)
	pkt[dnsOff+2] |= rd
	move(pkt[end:], data[:size])
	pkt = ctx.Packet() // the verifier's view of the packet depends on the size; start afresh
	pkt = ctx.Packet()
	if edns {
		opt := pkt[total-optLen:]
		opt[0] = 0
		binary.BigEndian.PutUint16(opt[1:], typeOPT)
		binary.BigEndian.PutUint16(opt[3:], UDPSize)
		opt[5], opt[6], opt[7], opt[8] = 0, 0, 0, 0
		if do {
			opt[7] = 0x80
		}
		binary.BigEndian.PutUint16(opt[9:], 0)
		ar := pkt[dnsOff+10:]
		binary.BigEndian.PutUint16(ar, binary.BigEndian.Uint16(ar)+1)
	}

	// Send it back where it came from.
	udp = (*udphdr)(unsafe.Pointer(&pkt[udpOff]))
	udp.sport, udp.dport = udp.dport, udp.sport
	udp.length = htons(uint16(total - udpOff))
	udp.check = 0

	addrOff := udpOff - 8 // the addresses end where UDP starts
	if v6 {
		addrOff = udpOff - 32
		ip := (*ip6hdr)(unsafe.Pointer(&pkt[ipOff]))
		ip.saddr, ip.daddr = ip.daddr, ip.saddr
		ip.payloadLen = htons(uint16(total - udpOff))
		ip.hops = 64
	} else {
		ip := (*ip4hdr)(unsafe.Pointer(&pkt[ipOff]))
		ip.saddr, ip.daddr = ip.daddr, ip.saddr
		ip.totLen = htons(uint16(total - ipOff))
		ip.ttl = 64
		ip.check = 0
		ip.check = htons(^fold(sum16(ctx, ipOff, ipOff+ip4Len)))
	}

	// The UDP checksum covers both addresses, the protocol, the length,
	// and UDP itself. The addresses sit right in front of the UDP header,
	// so that is one run of bytes to the end of the packet.
	sum := sum16(ctx, addrOff, total) + uint32(protoUDP) + uint32(total-udpOff)
	check := ^fold(sum)
	if check == 0 {
		check = 0xffff // zero would mean "no checksum"
	}
	udp.check = htons(check)

	eth = (*ethhdr)(unsafe.Pointer(&pkt[0]))
	eth.dst, eth.src = eth.src, eth.dst
	atomic.AddUint64(&served[found&3], 1)
	return bpf.XDPTx
}

// parse copies the name at the start of pkt to s.q, in lower case, and notes
// where its labels start. It returns the length of the name, or 0 if there
// is none that makes sense.
//
// A name is a series of labels, each a length byte followed by that many
// bytes, ending with the empty label. The loop over its bytes can end after
// any number of rounds. If the verifier followed it round by round, it would
// then check the rest of the program once for each of them, which is more
// work than it allows; with the kernel's iterator it does not.
func parse(pkt []byte, s *scratch) int {
	var it iterNum
	bpf_iter_num_new(&it, 0, MaxQuestion-4)
	defer bpf_iter_num_destroy(&it)

	left := 0 // bytes left in the current label
	for {
		p := bpf_iter_num_next(&it)
		if p == nil {
			return 0 // no end found
		}
		i := int(*p)
		if i < 0 || i >= MaxQuestion-4 || i >= len(pkt) {
			return 0
		}
		c := pkt[i]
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
}

// The loops below go over their bytes eight at a time, with the kernel's
// iterator. The verifier follows an ordinary loop round by round, learns from
// each way out of it how long the data was, and then checks what comes after
// the loop once for every length. For loops this long, in a program this
// size, that is more work than it allows.

// move copies src to the start of dst, which must have the room.
func move(dst, src []byte) {
	var it iterNum
	bpf_iter_num_new(&it, 0, MaxData/8+1)
	defer bpf_iter_num_destroy(&it)
	for {
		p := bpf_iter_num_next(&it)
		if p == nil {
			return
		}
		i := 8 * int(*p)
		if i < 0 || i > MaxData {
			return
		}
		if i+8 > len(src) {
			for k := 0; k < 8 && i+k < len(src); k++ { // the last few bytes
				dst[i+k] = src[i+k]
			}
			return
		}
		binary.LittleEndian.PutUint64(dst[i:], binary.LittleEndian.Uint64(src[i:]))
	}
}

// reverse writes the name in s.q, of n bytes, backwards to s.rev.
func reverse(s *scratch, n int) {
	if n < 0 || n > 255 {
		return
	}
	src, dst := s.q[:n], s.rev.Name[:n]
	var it iterNum
	bpf_iter_num_new(&it, 0, 256/8)
	defer bpf_iter_num_destroy(&it)
	for {
		p := bpf_iter_num_next(&it)
		if p == nil {
			return
		}
		i := 8 * int(*p)
		if i < 0 || i > 255 {
			return
		}
		if i+8 > n {
			for k := 0; k < 8 && i+k < n; k++ { // the last few bytes
				dst[i+k] = src[n-1-i-k]
			}
			return
		}
		// Eight bytes read one way round and written the other.
		binary.LittleEndian.PutUint64(dst[i:], binary.BigEndian.Uint64(src[n-8-i:]))
	}
}

// sum16 adds up the bytes of the packet from from up to to as 16 bit numbers
// in network byte order, which is what the checksums of IP and UDP are made
// from.
func sum16(ctx *bpf.XDP, from, to int) uint32 {
	pkt := ctx.Packet()
	if from < 0 || to < from || to > maxReply {
		return 0
	}
	b := pkt[from:to]
	var it iterNum
	bpf_iter_num_new(&it, 0, maxReply/8+1)
	defer bpf_iter_num_destroy(&it)
	sum := uint64(0)
	for {
		p := bpf_iter_num_next(&it)
		if p == nil {
			break
		}
		i := 8 * int(*p)
		if i < 0 || i > maxReply {
			break
		}
		if i+8 > len(b) {
			for k := 0; k < 8 && i+k < len(b); k++ { // the last few bytes
				if k&1 == 0 {
					sum += uint64(b[i+k]) << 8
				} else {
					sum += uint64(b[i+k])
				}
			}
			break
		}
		w := binary.BigEndian.Uint64(b[i:])
		sum += w>>48 + w>>32&0xffff + w>>16&0xffff + w&0xffff
	}
	return uint32(fold(uint32(sum&0xffff + sum>>16)))
}

// fold adds the carries of a ones' complement sum back in.
func fold(sum uint32) uint16 {
	sum = sum&0xffff + sum>>16
	sum = sum&0xffff + sum>>16
	return uint16(sum)
}
