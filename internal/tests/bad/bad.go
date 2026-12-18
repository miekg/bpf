// Package bad uses Go that cannot work in BPF. The test checks that each
// construct is reported at its source position.
package bad

import (
	"fmt"

	"github.com/miekg/bpf/bpf"
)

type Event struct{ N uint32 }

var (
	events  = make(chan Event, 8)
	counter = fmt.Sprint(1)
	start   = len(names)
	names   = make(map[string]int)
)

func work() {}

//bpf:xdp
func Run(ctx *bpf.XDP) int {
	go work()
	defer func() { _ = ctx }()
	counter += "x"
	start++
	s := fmt.Sprint(ctx.IngressIfindex)
	names[s]++
	ev := <-events
	f := 1.5 * float64(ev.N)
	buf := make([]byte, ev.N)
	local := map[int]int{}
	return int(f) + len(buf) + len(local) + int(either(ctx, start)) + len(dangling()) + loops(start) + text("x", start) + objects() + overMaps() + literals(start, buf) + globals(ctx, buf) + moreMaps(ctx)
}

func either(ctx *bpf.XDP, n int) byte {
	var buf [4]byte
	s := buf[:]
	if n > 2 {
		s = ctx.Packet()
	}
	return s[0]
}

func dangling() []byte {
	var buf [4]byte
	return buf[1:]
}

func loops(n int) int {
	for i := 0; i < n; i++ {
		defer work()
	}
	recover()
	for range 9_000_000 {
		n++
	}
	return n
}

//bpf:kernel task_struct
type ktask struct {
	Pid int32
}

//bpf:kernel mm_struct
type kmm struct {
	Users int32
}

var (
	perTask  = map[*ktask]int{}
	perMM    = map[*kmm]int{}
	perEvent = map[*Event]int{}
)

func objects() int {
	perTask[bpf.KernelPointer[ktask](0)]++
	return perMM[nil] + perEvent[nil]
}

type named struct {
	name string
}

func text(s string, n int) int {
	if s < "m" {
		n++
	}
	b := []byte(s)
	for _, r := range s {
		n += int(r)
	}
	t := s + "!"
	var v named
	v.name = t
	return n + len(b) + len(v.name) + len(string(rune(n)))
}

//bpf:lpm
var routes = make(map[lpmKey]uint32, 16)

type lpmKey struct {
	Bits uint32
	Addr [4]byte
}

var flows = make(map[uint32]uint64, 16)

func overMaps() int {
	n := 0
	for range routes {
		n++
	}
	for k := range flows {
		for j := range flows {
			n += int(k + j)
		}
	}
	var buf [8]byte
	for k := range flows {
		b := buf[:]
		n += int(b[k&7])
	}
	return n
}

func apply(f func(int) int, x int) int { return f(x) }

func literals(n int, pkt []byte) int {
	add := func(x int) int { return x + n }
	keep := add                                     // stored
	n += apply(func(x int) int { return x * n }, 3) // passed on
	if n > 3 {
		keep = func(x int) int { return x - n }
	}
	shorten := func() { pkt = pkt[1:] } // assigns to a slice of the function around it
	shorten()
	return keep(1) + len(pkt)
}

type cell struct{ next *cell }

//bpf:kernel task_struct
type kTask struct{ Tgid int32 }

func globals(ctx *bpf.XDP, pkt []byte) int {
	var c cell
	t := bpf.CurrentTask[kTask]()
	return gSlice(pkt) + gText("x") + gPointers(&c) + gKernel(t) + gMany(1, 2, 3, 4, 5, 6) + len(gResult(1))
}

//bpf:global
func gSlice(b []byte) int { return len(b) }

//bpf:global
func gText(s string) int { return len(s) }

//bpf:global
func gPointers(c *cell) int { return 1 }

//bpf:global
func gKernel(t *kTask) int { return 2 }

//bpf:global
func gMany(a, b, c, d, e, f int) int { return a + b + c + d + e + f }

//bpf:global
func gResult(n int) []byte { return nil }

//bpf:queue
var queue = make(chan uint32, 4)

//bpf:bloom
var set = make(map[uint32]struct{}, 100)

//bpf:bloom
var notASet = make(map[uint32]uint32, 100)

var nested = make(map[uint32]map[uint32]uint32, 4)

func helper(x int) int { return x }

var stages = [2]func(*bpf.XDP) int{0: other}

//bpf:xdp
func other(ctx *bpf.XDP) int { return 1 }

var helpers = [2]func(*bpf.XDP) int{1: notAProgram}

func notAProgram(ctx *bpf.XDP) int { return 1 }

func moreMaps(ctx *bpf.XDP) int {
	n := int(<-queue)
	delete(set, 3)
	for range set {
		n++
	}
	nested[1] = nil
	for range nested[2] {
		n++
	}
	n += stages[0](ctx)
	if f := stages[1]; f != nil {
		n++
		return f(ctx)
	}
	return n + helpers[1](ctx)
}

//bpf:socket_filter
func filter(ctx *bpf.SKB) int {
	var word uint64
	bpf.CopyFromUser(&word, 0)
	return len(ctx.Packet()) + bpf.SeqWrite(nil, &word)
}

//bpf:xdp.s
func sleepy(ctx *bpf.XDP) int { return 0 }

var sockets = make(map[uint32]*bpf.Sock, 4)

//bpf:sk_msg nosuch
func msgBad(ctx *bpf.SkMsg) int {
	if sockets[1] != nil {
		sockets[2] = nil
	}
	return bpf.SkAssign(nil, sockets, 1, 0)
}
