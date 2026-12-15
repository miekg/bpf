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
	return int(f) + len(buf) + len(local) + int(either(ctx, start)) + len(dangling()) + loops(start)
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
	return n
}
