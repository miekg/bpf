// Package progs exercises the kinds of program that are not about one
// packet on one interface: a socket filter, a sockops program, iterator
// programs and a sleepable program.
package progs

import (
	"math/bits"

	"github.com/miekg/bpf/bpf"
)

var Kept, Cut, Short uint64

// Filter is for a UDP socket: it sees a datagram from the UDP header on.
// Datagrams whose first byte is odd are dropped, and of the others only the
// first four bytes are kept if the second byte is 't'.
//
//bpf:socket_filter
func Filter(ctx *bpf.SKB) int {
	var head [2]byte
	if bpf.SkbLoad(ctx, 8, &head) != 0 {
		Short++
		return 0
	}
	if head[0]&1 == 1 {
		return 0
	}
	if head[1] == 't' {
		Cut++
		return 8 + 4
	}
	Kept++
	return int(ctx.Len)
}

// Conn is one end of a TCP connection, ports in host byte order.
type Conn struct {
	Local, Remote uint32
}

var (
	Opened  = make(map[Conn]uint32, 256) // what opened it: bpf.SockOpsActiveEstablished or ...Passive...
	Closed  = make(map[Conn]uint32, 256)
	Asked   uint64
	Initial uint32 = 40 // the receive window to start with, in packets
)

//bpf:sockops
func Conns(ctx *bpf.SockOps) int {
	c := Conn{ctx.LocalPort, bits.ReverseBytes32(ctx.RemotePort)}
	switch ctx.Op {
	case bpf.SockOpsActiveEstablished, bpf.SockOpsPassiveEstablished:
		Opened[c] = ctx.Op
		ctx.SetCallbacks(bpf.SockOpsStateFlag)
	case bpf.SockOpsState:
		if ctx.Args[1] == 7 { // TCP_CLOSE
			Closed[c] = ctx.Args[0]
		}
	case bpf.SockOpsRwndInit:
		Asked++
		ctx.Args[0] = Initial
	}
	return 1
}

//bpf:kernel task_struct
type task struct {
	Pid  int32
	Tgid int32
	Comm [16]byte
}

// Task is what Tasks writes for every thread.
type Task struct {
	Pid, Tgid int32
	Comm      [16]byte
}

//bpf:iter task
func Tasks(ctx *bpf.Tracing) int {
	t := bpf.Arg[task](ctx, 1)
	if t == nil {
		return 0 // after the last one
	}
	rec := Task{Pid: t.Pid, Tgid: t.Tgid, Comm: t.Comm}
	bpf.SeqWrite(ctx, &rec)
	return 0
}

// List writes the same as text, the way a file in /proc reads.
//
//bpf:iter task
func List(ctx *bpf.Tracing) int {
	t := bpf.Arg[task](ctx, 1)
	if bpf.SeqNum(ctx) == 0 {
		bpf.SeqPrintf(ctx, "    TGID      PID COMM\n")
	}
	if t == nil {
		return 0
	}
	comm := t.Comm
	bpf.SeqPrintf(ctx, "%8d %8d %s\n", t.Tgid, t.Pid, &comm)
	return 0
}

// Where is an address in the memory of the process that reads from Peek.
var Where uint64

// Peek is sleepable, so it may wait for user memory: it writes what it
// finds at Where once, for the task that is reading.
//
//bpf:iter.s task
func Peek(ctx *bpf.Tracing) int {
	t := bpf.Arg[task](ctx, 1)
	if t == nil || bpf.SeqNum(ctx) != 0 {
		return 0
	}
	var word uint64
	if bpf.CopyFromUser(&word, Where) != 0 {
		word = 0xbad
	}
	bpf.SeqWrite(ctx, &word)
	return 0
}
