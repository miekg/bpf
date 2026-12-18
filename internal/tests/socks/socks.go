// Package socks exercises maps of sockets with the programs that use
// them: a sockops program that collects connections, an sk_msg program
// that judges and redirects what they send, and an sk_lookup program that
// hands incoming connections to a listener of its choice.
package socks

import (
	"math/bits"

	"github.com/miekg/bpf/bpf"
)

// Conn names one end of a TCP connection by its ports, in host byte order.
type Conn struct {
	Local, Remote uint32
}

var Conns = make(map[Conn]*bpf.Sock, 64)

//bpf:array
var Listeners = make(map[uint32]*bpf.Sock, 4)

// Watch limits Track to connections that have this port on either side.
var Watch uint32

//bpf:sockops
func Track(ctx *bpf.SockOps) int {
	c := Conn{ctx.LocalPort, bits.ReverseBytes32(ctx.RemotePort)}
	if c.Local != Watch && c.Remote != Watch {
		return 1
	}
	switch ctx.Op {
	case bpf.SockOpsActiveEstablished, bpf.SockOpsPassiveEstablished:
		Conns[c] = ctx.Sock()
	}
	return 1
}

var (
	Bytes, Dropped, Moved uint64
	To                    Conn // the socket that gets what starts with 'r'
)

// Msg sees what the connections in Conns send. A message that starts with
// 'x' is refused; one that starts with 'r' is put in the receive queue of
// the socket To instead of being sent.
//
//bpf:sk_msg Conns
func Msg(ctx *bpf.SkMsg) int {
	Bytes += uint64(ctx.Size)
	data := ctx.Data()
	if len(data) < 1 {
		return bpf.SkPass
	}
	switch data[0] {
	case 'x':
		Dropped++
		return bpf.SkDrop
	case 'r':
		Moved++
		return bpf.MsgRedirect(ctx, Conns, To, bpf.Ingress)
	}
	return bpf.SkPass
}

// Door is a port nothing listens on. Steer gives TCP connections to it to
// the listener in slot 0, and datagrams to nobody.
var (
	Door          uint32
	Steered, None uint64
)

//bpf:sk_lookup
func Steer(ctx *bpf.SkLookup) int {
	if ctx.LocalPort != Door || ctx.Protocol != 6 {
		return bpf.SkPass
	}
	if bpf.SkAssign(ctx, Listeners, 0, 0) != 0 {
		None++
		return bpf.SkPass
	}
	Steered++
	return bpf.SkPass
}
