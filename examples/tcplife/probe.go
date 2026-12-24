//go:build bpf

package main

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
	"sync/atomic"

	"github.com/miekg/bpf"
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

// The kernel has an address as 32 bit numbers that hold its bytes in the
// order they are sent. addr4 and addr6 make a netip.Addr of them.
func addr4(w uint32) netip.Addr {
	var b [4]byte
	binary.NativeEndian.PutUint32(b[:], w)
	return netip.AddrFrom4(b)
}

func addr6(w *[4]uint32) netip.Addr {
	var b [16]byte
	for i := range w {
		binary.NativeEndian.PutUint32(b[4*i:], w[i])
	}
	return netip.AddrFrom16(b)
}

// key fills in the two ends of the connection. Addresses are 24 bytes and
// the stack of a BPF program is 512 for all the functions that are in a
// call at once, so they are made where they go and not kept in between.
func key(ctx *bpf.SockOps, c *Conn) {
	// The kernel has the remote port in network byte order.
	lport, rport := uint16(ctx.LocalPort), uint16(bits.ReverseBytes32(ctx.RemotePort))
	if ctx.Family == afInet {
		c.Local = netip.AddrPortFrom(addr4(ctx.LocalIP4), lport)
		c.Remote = netip.AddrPortFrom(addr4(ctx.RemoteIP4), rport)
		return
	}
	// Copies: the kernel does not let a pointer into the context be
	// passed on.
	w := ctx.LocalIP6
	c.Local = netip.AddrPortFrom(addr6(&w), lport)
	w = ctx.RemoteIP6
	c.Remote = netip.AddrPortFrom(addr6(&w), rport)
}

// A sockops program runs at the events in the life of every TCP connection
// of the processes in the cgroup it is attached to.
//
//bpf:sockops
func life(ctx *bpf.SockOps) int {
	var ev Event
	switch ctx.Op {
	case bpf.SockOpsActiveEstablished, bpf.SockOpsPassiveEstablished:
		key(ctx, &ev.Conn)
		born[ev.Conn] = bpf.KtimeGetNs()
		// State changes are only reported for connections that ask.
		ctx.SetCallbacks(bpf.SockOpsStateFlag)

	case bpf.SockOpsState:
		if ctx.Args[1] != tcpClose { // Args[0] is the old state, Args[1] the new
			return 1
		}
		key(ctx, &ev.Conn)
		start, ok := born[ev.Conn]
		if !ok {
			return 1
		}
		delete(born, ev.Conn)
		ev.Sent, ev.Received = ctx.BytesAcked, ctx.BytesReceived
		ev.Ns = bpf.KtimeGetNs() - start
		select {
		case events <- ev:
		default:
			atomic.AddUint64(&lost, 1)
		}
	}
	return 1
}
