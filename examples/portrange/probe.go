//go:build bpf

package main

import (
	"sync/atomic"

	"github.com/miekg/bpf/bpf"
)

// A map of sockets. Userland puts its listener in slot 0.
//
//bpf:array
var listeners = make(map[uint32]*bpf.Sock, 1)

var (
	first, last uint32 // the ports to take, set by userland
	steered     uint64
)

const tcp = 6

// An sk_lookup program runs when the kernel looks for the socket that gets
// a new connection. It can pick one itself, whatever port that socket is
// bound to. With nothing picked the kernel looks as it always does.
//
//bpf:sk_lookup
func steer(ctx *bpf.SkLookup) int {
	if ctx.Protocol != tcp || ctx.LocalPort < first || ctx.LocalPort > last {
		return bpf.SkPass
	}
	if bpf.SkAssign(ctx, listeners, 0, 0) == 0 {
		atomic.AddUint64(&steered, 1)
	}
	return bpf.SkPass
}
