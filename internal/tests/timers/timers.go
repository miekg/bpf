// Package timers exercises time.AfterFunc, which is a timer of the kernel.
// The test runs Run both in the kernel and as plain Go, and looks at what
// the functions of the timers have counted a moment later.
package timers

import (
	"sync/atomic"
	"time"

	"github.com/miekg/bpf"
)

var (
	Ticks uint32 // tick has run this often
	Bumps uint32
	Never uint32

	Seen   = make(map[uint32]uint64, 16)
	Sweeps uint32
)

// sweep goes through a map and takes entries out, and comes back once.
func sweep() {
	for k, v := range Seen {
		if v < 100 {
			delete(Seen, k)
		}
	}
	if atomic.AddUint32(&Sweeps, 1) < 2 {
		time.AfterFunc(5*time.Millisecond, sweep)
	}
}

// tick sets its own timer again, twice.
func tick() {
	if atomic.AddUint32(&Ticks, 1) < 3 {
		time.AfterFunc(10*time.Millisecond, tick)
	}
}

func bump() { atomic.AddUint32(&Bumps, 1) }

func never() { atomic.AddUint32(&Never, 1) }

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	if len(pkt) < 16 {
		return 1
	}
	switch pkt[0] {
	case 1:
		time.AfterFunc(20*time.Millisecond, tick)
		return 10
	case 2:
		// Stopped before it goes off.
		t := time.AfterFunc(time.Hour, never)
		if t.Stop() {
			return 20
		}
		return 21
	case 3:
		// Set to go off sooner.
		t := time.AfterFunc(time.Hour, bump)
		if t.Reset(5 * time.Millisecond) {
			return 30
		}
		return 31
	case 4:
		// Stopping twice: the second time there is nothing to stop.
		t := time.AfterFunc(time.Hour, never)
		r := uint32(40)
		if t.Stop() {
			r++
		}
		if t.Stop() {
			r += 2
		}
		return r
	case 5:
		// A function literal, and a time that is past.
		time.AfterFunc(-time.Second, func() { atomic.AddUint32(&Bumps, 10) })
		return 50
	case 6:
		Seen[1], Seen[2], Seen[3] = 50, 150, 7
		time.AfterFunc(5*time.Millisecond, sweep)
		return 60
	}
	return 2
}
