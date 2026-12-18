//go:build bpf

package main

import (
	"math/bits"
	"sync/atomic"

	"github.com/miekg/bpf/bpf"
)

const (
	afInet   = 2
	tcpClose = 7
)

var (
	// When each connection was established. The least recently used one
	// goes when the map is full, so a connection that never closes
	// properly does not stay forever.
	//
	//bpf:lru
	born = make(map[Conn]uint64, 16384)

	events = make(chan Event, 1024)
	lost   uint64 // events dropped because userland was too slow
)

func key(ctx *bpf.SockOps) Conn {
	c := Conn{
		Family:     ctx.Family,
		LocalPort:  ctx.LocalPort,
		RemotePort: bits.ReverseBytes32(ctx.RemotePort), // the kernel has it in network byte order
	}
	if c.Family == afInet {
		c.Local[0], c.Remote[0] = ctx.LocalIP4, ctx.RemoteIP4
	} else {
		c.Local, c.Remote = ctx.LocalIP6, ctx.RemoteIP6
	}
	return c
}

// A sockops program runs at the events in the life of every TCP connection
// of the processes in the cgroup it is attached to.
//
//bpf:sockops
func life(ctx *bpf.SockOps) int {
	switch ctx.Op {
	case bpf.SockOpsActiveEstablished, bpf.SockOpsPassiveEstablished:
		born[key(ctx)] = bpf.KtimeGetNs()
		// State changes are only reported for connections that ask.
		ctx.SetCallbacks(bpf.SockOpsStateFlag)

	case bpf.SockOpsState:
		if ctx.Args[1] != tcpClose { // Args[0] is the old state, Args[1] the new
			return 1
		}
		c := key(ctx)
		start, ok := born[c]
		if !ok {
			return 1
		}
		delete(born, c)
		ev := Event{
			Conn:     c,
			Sent:     ctx.BytesAcked,
			Received: ctx.BytesReceived,
			Ns:       bpf.KtimeGetNs() - start,
		}
		select {
		case events <- ev:
		default:
			atomic.AddUint64(&lost, 1)
		}
	}
	return 1
}
