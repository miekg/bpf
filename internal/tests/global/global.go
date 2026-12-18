// Package global exercises //bpf:global functions. The test runs Run in
// the kernel and as plain Go and compares the results, panics included.
package global

import "github.com/miekg/bpf/bpf"

type Stat struct {
	Sum   uint64
	Count uint32
	Last  [4]byte
}

type Pair struct{ A, B uint32 }

var Calls uint64

var Stats map[uint32]Stat

// A number in, a number out.
//
//bpf:global
func triple(x uint32) uint32 { return 3*x + 1 }

// A pointer to memory of the caller: written through.
//
//bpf:global
func account(st *Stat, n uint32, b byte) {
	st.Sum += uint64(n)
	st.Count++
	st.Last[n%4] = b
}

// A struct by value and results that do not fit a register.
//
//bpf:global
func swap(p Pair) (Pair, bool) {
	return Pair{p.B, p.A}, p.A > p.B
}

// The context, and a panic: the index can be out of range.
//
//bpf:global
func peek(ctx *bpf.XDP, i uint32) byte {
	pkt := ctx.Packet()
	Calls++
	return pkt[i]
}

// A global function that calls an ordinary one and another global one.
//
//bpf:global
func mix(st *Stat, x uint32) uint64 {
	account(st, triple(x), byte(x))
	return fold(st)
}

func fold(st *Stat) uint64 {
	return st.Sum ^ uint64(st.Count)<<32 ^ uint64(st.Last[1])<<8
}

// A pointer to an array.
//
//bpf:global
func fill(buf *[16]byte, with byte) int {
	n := 0
	for i := range buf {
		if buf[i] == 0 {
			buf[i] = with
			n++
		}
	}
	return n
}

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	if len(pkt) < 8 {
		return 0
	}
	x := uint32(pkt[0]) | uint32(pkt[1])<<8
	var st Stat
	st.Sum = uint64(pkt[2])
	r := uint64(triple(x))
	account(&st, x, pkt[3])
	account(&st, uint32(pkt[4]), pkt[5])
	p, bigger := swap(Pair{x, uint32(pkt[6])})
	r = r*31 + uint64(p.A) + uint64(p.B)<<16
	if bigger {
		r++
	}
	r = r*31 + mix(&st, x)
	var buf [16]byte
	buf[pkt[7]%16] = 1
	buf[3] = pkt[2]
	r = r*31 + uint64(fill(&buf, pkt[1]))
	for _, b := range buf {
		r = r*31 + uint64(b)
	}
	// A value in a map is memory too.
	k := x % 4
	if s, ok := Stats[k]; ok {
		account(&s, x, 9)
		Stats[k] = s
	} else {
		Stats[k] = st
	}
	// Out of range for short packets: the panic comes back through the
	// global function and ends the program with 0.
	r = r*31 + uint64(peek(ctx, uint32(pkt[7])))
	r = r*31 + st.Sum + uint64(st.Count) + uint64(st.Last[0]) + uint64(st.Last[3])
	return uint32(r&0x7fffffff | 1)
}

// The context of the other kinds of program. These only have to load: the
// kernel checks that what is passed is the context.

var Seen [5]uint64

//bpf:global
func traced(ctx *bpf.Tracing, n uint32) uint64 { Seen[n%5]++; return bpf.GetCurrentPidTgid() }

//bpf:tp_btf sys_enter
func Enter(ctx *bpf.Tracing) int { return int(traced(ctx, 0) & 0) }

//bpf:global
func raw(ctx *bpf.RawTracepoint, n uint32) uint64 { Seen[n%5]++; return ctx.Args[0] }

//bpf:raw_tracepoint sys_enter
func Raw(ctx *bpf.RawTracepoint) int { return int(raw(ctx, 1) & 0) }

//bpf:global
func point(ctx *bpf.SyscallEnter, n uint32) int64 { Seen[n%5]++; return ctx.ID }

//bpf:tracepoint syscalls/sys_enter_getpid
func Point(ctx *bpf.SyscallEnter) int { return int(point(ctx, 2) & 0) }

//bpf:global
func skb(ctx *bpf.SKB, n uint32) uint32 { Seen[n%5]++; return uint32(len(ctx.Packet())) }

//bpf:tc ingress
func TC(ctx *bpf.SKB) int { return int(skb(ctx, 3) & 0) }

//bpf:global
func sample(ctx *bpf.PerfEvent, n uint32) uint64 { Seen[n%5]++; return ctx.SamplePeriod }

//bpf:perf_event
func Sample(ctx *bpf.PerfEvent) int { return int(sample(ctx, 4) & 0) }
