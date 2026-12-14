// Package lang exercises parts of the Go language beyond arithmetic. The
// test runs Run both in the kernel and as plain Go and compares the results.
package lang

import (
	"encoding/binary"
	"math/bits"
	"unsafe"

	"github.com/miekg/bpf/bpf"
)

func mix(h, v uint64) uint64 {
	h ^= v
	h *= 0x100000001b3
	return h
}

// ---- package-level variables initialised with tables ----

type rule struct {
	Port   uint16
	Weight int32
	Tag    [3]uint8
}

var (
	weights = [4]uint32{1, 10, 100, 1000}
	sparse  = [8]int16{2: -7, 5: 300, 40 - 33: 9}
	grid    = [2][3]uint8{{1, 2, 3}, {4, 5, 6}}
	rules   = [3]rule{
		{Port: 80, Weight: -5, Tag: [3]uint8{'w', 'e', 'b'}},
		{443, 7, [3]uint8{'t', 'l', 's'}},
		{Port: 53},
	}
	conf = struct {
		Limit uint64
		On    bool
		Scale uint16
	}{Limit: 1 << 40, On: true, Scale: (3 + 4) * 2}
)

func tables(h uint64, a, b uint8) uint64 {
	h = mix(h, uint64(weights[a&3]))
	h = mix(h, uint64(sparse[b&7]))
	h = mix(h, uint64(grid[a&1][b%3]))
	r := &rules[a%3]
	h = mix(h, uint64(r.Port)+uint64(r.Weight)+uint64(r.Tag[b%3]))
	if conf.On {
		h = mix(h, conf.Limit+uint64(conf.Scale))
	}
	return h
}

// ---- several results, structs by value ----

type pair struct {
	a uint32
	b uint16
	c [3]uint8
}

func divmod(x, y uint32) (q, r uint32, ok bool) {
	if y == 0 {
		return 0, 0, false
	}
	return x / y, x % y, true
}

func minmax(a, b int16) (int16, int16) {
	if a < b {
		return a, b
	}
	return b, a
}

// swap gets its own copy of p: the caller's struct must not change.
func swap(p pair) pair {
	p.a, p.b = uint32(p.b), uint16(p.a)
	p.c[1]++
	return p
}

func (p pair) sum() uint32 {
	return p.a + uint32(p.b) + uint32(p.c[0]) + uint32(p.c[1]) + uint32(p.c[2])
}

func build(a, b uint8) (pair, bool) {
	return pair{a: uint32(a) * 3, b: uint16(b), c: [3]uint8{a, b, a ^ b}}, a > b
}

// tail returns a slice and a value: the rest of the packet and its first
// byte.
func tail(pkt []byte, n int) ([]byte, uint8) {
	return pkt[n:], pkt[n]
}

func scale(p pair, by uint32, q pair, flip bool) uint32 {
	if flip {
		return q.sum()*by + p.a
	}
	return p.sum()*by + q.a
}

func calls(h uint64, pkt []byte) uint64 {
	a, b := pkt[0], pkt[1]
	q, r, ok := divmod(uint32(a)*7, uint32(b&3))
	if ok {
		h = mix(h, uint64(q)<<8|uint64(r))
	}
	lo, hi := minmax(int16(int8(a))*50, int16(int8(b))*50)
	h = mix(h, uint64(lo)^uint64(hi)<<16)

	p, big := build(a, b)
	s := swap(p)
	h = mix(h, uint64(p.sum())<<32|uint64(s.sum()))
	h = mix(h, uint64(scale(p, 3, s, big)))
	if _, big2 := build(b, a); big2 {
		h = mix(h, uint64(swap(swap(p)).c[1]))
	}

	rest, first := tail(pkt, 4+int(a&7))
	h = mix(h, uint64(first)+uint64(rest[1])<<8)
	return h
}

// ---- range ----

func ranges(h uint64, pkt []byte) uint64 {
	a := [5]uint16{uint16(pkt[0]), 2, uint16(pkt[1]) << 4, 7, 9}
	var s uint32
	for i, v := range a { // over an array value
		s += uint32(v) * uint32(i+1)
	}
	for i := range a {
		a[i] += uint16(i) * 3
	}
	for _, v := range &a { // over a pointer to an array
		s ^= uint32(v) << 3
	}
	for i, row := range grid { // over a package-level table
		for j, c := range row {
			s += uint32(c) * uint32(i*3+j+1)
		}
	}
	for i, b := range pkt[8:24] { // over part of the packet
		s = s*31 + uint32(b) + uint32(i)
	}
	for i := range 6 {
		s += uint32(pkt[30+i]) << uint(i)
	}
	head := pkt[2:10]
	s += uint32(len(head))*1000 + uint32(len(head[3:]))
	return mix(h, uint64(s))
}

// ---- == on structs and arrays ----

type endpoint struct {
	addr [4]uint8
	port uint16
}

type flow struct {
	proto    uint8 // followed by padding, which == must ignore
	src, dst endpoint
	_        uint16
	id       uint32
}

func makeFlow(pkt []byte, at int) flow {
	return flow{
		proto: pkt[at] & 1,
		src:   endpoint{[4]uint8{10, 0, pkt[at+1] & 1, 1}, uint16(pkt[at+2]&1) << 9},
		dst:   endpoint{[4]uint8{10, 0, 0, pkt[at+3] & 1}, 443},
		id:    uint32(pkt[at+4]&1) << 20,
	}
}

func compares(h uint64, pkt []byte) uint64 {
	x, y := makeFlow(pkt, 20), makeFlow(pkt, 26)
	if x == y {
		h = mix(h, 1)
	}
	if x.src != y.src {
		h = mix(h, 2)
	}
	same := x.dst == y.dst // as a value
	if same && x.proto == y.proto {
		h = mix(h, 3)
	}
	if x.src.addr == y.src.addr || x == (flow{}) {
		h = mix(h, 4)
	}
	a := [3]uint16{uint16(pkt[32] & 1), 7, uint16(pkt[33]&1) << 8}
	b := [3]uint16{uint16(pkt[34] & 1), 7, uint16(pkt[35]&1) << 8}
	if a != b {
		h = mix(h, 5)
	}
	p, q := &x, &y
	p.id, q.id = 0, 0
	if *p == *q {
		h = mix(h, 6)
	}
	if rules[pkt[36]%3] == rules[pkt[37]%3] { // elements of a package-level table
		h = mix(h, 7)
	}
	return h
}

// ---- packet headers as structs ----

type ethhdr struct {
	dst, src [6]byte
	proto    uint16 // big-endian
}

type iphdr struct {
	verIHL, tos  uint8
	totLen, id   uint16
	frag         uint16
	ttl, proto   uint8
	csum         uint16
	saddr, daddr [4]byte
}

type tcphdr struct {
	sport, dport uint16
	seq          uint32
}

func ttlOf(ip *iphdr) uint8 { return ip.ttl + ip.proto }

func headers(h uint64, pkt []byte) uint64 {
	eth := (*ethhdr)(unsafe.Pointer(&pkt[0]))
	h = mix(h, uint64(bits.ReverseBytes16(eth.proto)))
	h = mix(h, uint64(eth.src[2])+uint64(eth.dst[5])<<8)

	ip := (*iphdr)(unsafe.Pointer(&pkt[14]))
	h = mix(h, uint64(ip.ttl)|uint64(bits.ReverseBytes16(ip.totLen))<<8|uint64(ip.saddr[3])<<24)
	if ip.saddr == ip.daddr {
		h = mix(h, 9)
	}

	// The TCP header sits at an offset read from the packet.
	ihl := int(ip.verIHL&3) * 4
	tcp := (*tcphdr)(unsafe.Pointer(&pkt[14+ihl]))
	h = mix(h, uint64(bits.ReverseBytes32(tcp.seq))+uint64(bits.ReverseBytes16(tcp.dport))<<32)
	h = mix(h, bits.ReverseBytes64(uint64(tcp.sport)))

	// Writing through a header, and passing one to a function.
	ip.ttl--
	eth.dst[0] = 0xff
	tcp.dport = bits.ReverseBytes16(8080)
	h = mix(h, uint64(pkt[22])+uint64(pkt[0])<<8+uint64(pkt[14+ihl+3])<<16)
	h = mix(h, uint64(ttlOf(ip)))

	// Writing numbers into the packet in either byte order, at a constant
	// and at a run-time offset.
	n := int(pkt[1] & 7)
	binary.BigEndian.PutUint16(pkt[40:], uint16(h))
	binary.BigEndian.PutUint32(pkt[42+n:], uint32(h>>8))
	binary.LittleEndian.PutUint64(pkt[50:], h)
	binary.LittleEndian.PutUint16(pkt[58:60], 0xbeef)
	for i := 40; i < 60; i++ {
		h = mix(h, uint64(pkt[i]))
	}
	return h
}

// ---- more arguments than registers, min and max ----

func six(a, b, c, d, e, f uint32) uint32 {
	return a + 2*b + 3*c + 4*d + 5*e + 6*f
}

// straddle has a slice whose two words end up on either side of the split
// between registers and the overflow block.
func straddle(a, b, c uint32, pkt []byte, d int16) uint32 {
	return a + b + c + uint32(pkt[3]) + uint32(d)
}

// many takes nine words of arguments and returns two results.
func many(h uint64, pkt []byte, p pair, a, b uint8, q *pair, last int32) (uint64, bool) {
	q.a += uint32(a)
	p.c[0] = b // a copy: the caller's struct must not change
	return mix(h, uint64(p.sum())+uint64(pkt[9])+uint64(last)), a > b
}

func limits(h uint64, pkt []byte) uint64 {
	a, b := pkt[0], pkt[1]
	h = mix(h, uint64(six(uint32(a), 1, uint32(b), 3, 4, uint32(a)*uint32(b))))
	h = mix(h, uint64(straddle(1, 2, 3, pkt[40:], -7)))
	p, _ := build(a, b)
	q := p
	r, bigger := many(h, pkt, p, a, b, &q, int32(int8(a))*1000)
	if bigger {
		h = mix(r, uint64(q.a)-uint64(p.a))
	}
	h = mix(h, uint64(p.sum()))

	lo, hi := int16(int8(a))*3, int16(int8(b))*3
	h = mix(h, uint64(min(lo, hi))<<16|uint64(uint16(max(lo, hi, 100))))
	h = mix(h, uint64(min(a, b, 77))+uint64(max(uint32(a), uint32(b)<<4)))
	return h
}

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	a, b := pkt[0], pkt[1]

	h := uint64(14695981039346656037)
	h = tables(h, a, b)
	h = calls(h, pkt)
	h = ranges(h, pkt)
	h = compares(h, pkt)
	h = headers(h, pkt)
	h = limits(h, pkt)
	return uint32(h) ^ uint32(h>>32)
}
