// Package moremaps exercises the less common kinds of map: queues and
// stacks, a bloom filter, maps of maps, an array of programs and the maps
// XDP redirects through. The test runs Run in the kernel and as plain Go
// and compares the results.
package moremaps

import "github.com/miekg/bpf/bpf"

type Job struct {
	ID   uint32
	Cost uint16
	Tag  [2]byte
}

type Flow struct {
	Src, Dst uint32
}

type Stat struct {
	N    uint64
	Last uint32
}

//bpf:queue
var Jobs = make(chan Job, 8)

//bpf:queue
var Undo = make(chan int16, 4)

// Pile is a stack: last in, first out. As plain Go it is a channel like any
// other, first in, first out, so Lifo is only checked in the kernel.
//
//bpf:stack
var Pile = make(chan uint32, 4)

//bpf:bloom
var Seen = make(map[Flow]struct{}, 1000)

// Tenants has a map of flows for every tenant userland has made one for.
var Tenants = make(map[uint32]map[Flow]uint64, 16)

//bpf:array
var Slots = make(map[uint32]map[uint32]*Stat, 4)

var (
	Ports = bpf.NewDevMap(8)
	CPUs  = bpf.NewCPUMap(4)
)

var Stages = [4]func(*bpf.XDP) uint32{1: Even, 2: Odd}

var Dropped, Handed uint64

//bpf:xdp
func Even(ctx *bpf.XDP) uint32 {
	Handed++
	return 1000 + uint32(len(ctx.Packet()))&^1
}

//bpf:xdp
func Odd(ctx *bpf.XDP) uint32 {
	Handed += 3
	return 2000 + uint32(len(ctx.Packet())) | 1
}

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	if len(pkt) < 16 {
		return 0
	}
	a := uint32(pkt[1])
	b := uint32(pkt[2]) | uint32(pkt[3])<<8
	f := Flow{a % 5, b % 7}
	switch pkt[0] % 12 {
	case 0: // into the queue; dropped when it is full
		select {
		case Jobs <- Job{ID: b, Cost: uint16(a), Tag: [2]byte{pkt[4], pkt[5]}}:
			return 1
		default:
			Dropped++
			return 2
		}
	case 1: // out of the queue
		select {
		case j := <-Jobs:
			return 10 + j.ID*3 + uint32(j.Cost) + uint32(j.Tag[0])<<8 + uint32(j.Tag[1])
		default:
			return 3
		}
	case 2: // a queue of signed numbers
		select {
		case Undo <- int16(b) - 30000:
			return 4
		default:
		}
		return 5
	case 3:
		select {
		case x := <-Undo:
			if x < 0 {
				return 6 + uint32(-x)
			}
			return 7 + uint32(x)*2
		default:
			return 8
		}
	case 4: // the set
		Seen[f] = struct{}{}
		return 9
	case 5:
		if _, ok := Seen[f]; ok {
			return 11
		}
		return 12
	case 6: // a map out of a map of maps
		flows := Tenants[a%4]
		if flows == nil {
			return 13
		}
		flows[f] += uint64(b)
		if v, ok := flows[Flow{f.Dst, f.Src}]; ok {
			return 14 + uint32(v)
		}
		return 15 + uint32(flows[f])
	case 7: // reading and deleting through a map that may not be there
		n := Tenants[a%4][f]
		delete(Tenants[a%4], f)
		_, still := Tenants[a%4][f]
		if still {
			return 16
		}
		return 17 + uint32(n)
	case 8: // an array of maps whose values are pointers
		if st := Slots[a%6][b%3]; st != nil {
			st.N += uint64(a)
			st.Last = b
			return 18 + uint32(st.N)
		}
		inner, ok := Slots[a%6]
		if !ok || inner == nil {
			return 19
		}
		inner[b%3] = &Stat{N: 1, Last: b}
		return 20
	case 9: // where to send the packet
		if a%2 == 0 {
			return Ports.Redirect(a%10, bpf.XDPPass)
		}
		return CPUs.Redirect(a%5, bpf.XDPDrop)
	case 10: // hand over to another program, if there is one
		if next := Stages[a%4]; next != nil {
			return next(ctx)
		}
		return 21
	}
	// Hand over, or panic: an empty slot, or no such slot.
	Handed += 10
	return Stages[a%6](ctx)
}

// Lifo pushes five numbers on a stack that holds four, and takes out three.
//
//bpf:xdp
func Lifo(ctx *bpf.XDP) uint32 {
	full := uint32(0)
	for i := uint32(1); i <= 5; i++ {
		select {
		case Pile <- i:
		default:
			full = full*10 + i
		}
	}
	r := full
	for i := 0; i < 3; i++ {
		select {
		case x := <-Pile:
			r = r*10 + x
		default:
			r = r*10 + 9
		}
	}
	return r
}
