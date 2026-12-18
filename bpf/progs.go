package bpf

import (
	"fmt"
	"os"
	"unsafe"
)

// SkbLoad copies bytes of the packet, from the given offset on, into dst.
// It returns 0, or a negative error when the packet is too short, in which
// case dst is zeroed. This is how a socket filter reads the packet, which
// has no Packet method to use; the other programs that get an SKB can use
// it too, to reach parts of a packet that Packet does not cover.
func SkbLoad[T any](ctx *SKB, offset int, dst *T) int {
	b := unsafe.Slice((*byte)(unsafe.Pointer(dst)), unsafe.Sizeof(*dst))
	if offset < 0 || offset+len(b) > len(ctx.pkt) {
		clear(b)
		return -14 // EFAULT
	}
	copy(b, ctx.pkt[offset:])
	return 0
}

// CopyFromUser copies memory of the current process at addr into dst, and
// returns 0 or a negative error. Unlike ProbeReadUser it waits for memory
// that is not there at the moment, paged out for example, instead of
// failing. Waiting is something only a sleepable program may do: one whose
// directive ends in .s, as in //bpf:lsm.s file_open.
func CopyFromUser[T any](dst *T, addr uint64) int { return 0 }

// SockOps is the context of a //bpf:sockops program (struct bpf_sock_ops),
// which the kernel runs at the events in the life of a TCP connection of a
// process in the cgroup the program is attached to. Op says which event.
// Addresses and RemotePort are in network byte order, LocalPort is not.
//
// For the events that ask a question (SockOpsTimeoutInit, SockOpsRwndInit,
// SockOpsNeedsECN, SockOpsBaseRTT) the answer goes in Args[0]; -1 there
// means "no opinion". The program itself returns 1.
type SockOps struct {
	Op                      uint32
	Args                    [4]uint32 // the arguments of the event, and the reply
	Family                  uint32
	RemoteIP4               uint32
	LocalIP4                uint32
	RemoteIP6               [4]uint32
	LocalIP6                [4]uint32
	RemotePort              uint32
	LocalPort               uint32
	IsFullsock              uint32
	SndCwnd                 uint32
	SrttUs                  uint32 // the smoothed round trip time, times 8, in microseconds
	Callbacks               uint32 // as set with SetCallbacks
	State                   uint32
	RttMin                  uint32
	SndSsthresh             uint32
	RcvNxt                  uint32
	SndNxt                  uint32
	SndUna                  uint32
	MssCache                uint32
	EcnFlags                uint32
	RateDelivered           uint32
	RateIntervalUs          uint32
	PacketsOut              uint32
	RetransOut              uint32
	TotalRetrans            uint32
	SegsIn                  uint32
	DataSegsIn              uint32
	SegsOut                 uint32
	DataSegsOut             uint32
	LostOut                 uint32
	SackedOut               uint32
	TxHash                  uint32
	BytesReceived           uint64
	BytesAcked              uint64
	sk, skbData, skbDataEnd uint64
	SkbLen                  uint32
	SkbTCPFlags             uint32
	SkbHwtstamp             uint64
}

// SetCallbacks asks for the events that are not delivered unless asked
// for, for this connection: a combination of the SockOps...Flag values.
func (s *SockOps) SetCallbacks(flags uint32) int {
	s.Callbacks = flags
	return 0
}

// The events of a sockops program: SockOps.Op.
const (
	SockOpsVoid               = iota
	SockOpsTimeoutInit        // reply: the SYN retransmission timeout to start with
	SockOpsRwndInit           // reply: the initial receive window, in packets
	SockOpsTCPConnect         // right before an active connection starts
	SockOpsActiveEstablished  // a connection this side opened is established
	SockOpsPassiveEstablished // a connection the other side opened is established
	SockOpsNeedsECN           // reply: whether the congestion control needs ECN
	SockOpsBaseRTT            // reply: the base round trip time
	SockOpsRTO                // a retransmission timeout fired; needs SockOpsRTOFlag
	SockOpsRetrans            // a segment was retransmitted; needs SockOpsRetransFlag
	SockOpsState              // the TCP state changed: Args[0] is the old, Args[1] the new state; needs SockOpsStateFlag
	SockOpsTCPListen          // a socket started to listen
	SockOpsRTT                // a round trip time was measured; needs SockOpsRTTFlag
)

// Flags for (*SockOps).SetCallbacks.
const (
	SockOpsRTOFlag     = 1 << 0
	SockOpsRetransFlag = 1 << 1
	SockOpsStateFlag   = 1 << 2
	SockOpsRTTFlag     = 1 << 3
)

// An iterator program, //bpf:iter task for example, runs once for every
// object of that kind when userland reads from it, and what it writes with
// SeqWrite and SeqPrintf is what the reader gets. Its context is a Tracing:
// argument 1 is the object, read with Arg, and nil in one last call after
// the last object.

// SeqWrite writes the bytes of v to the reader of an iterator program. It
// returns 0, or a negative error when the reader's buffer is full, in
// which case the kernel calls the program again for the same object.
func SeqWrite[T any](ctx *Tracing, v *T) int { return 0 }

// SeqPrintf writes text to the reader of an iterator program. The format
// follows Printf; up to twelve values can be given.
func SeqPrintf(ctx *Tracing, format string, args ...any) int {
	fmt.Fprintf(os.Stdout, format, args...)
	return 0
}

// SeqNum returns how many objects this run of an iterator program has gone
// through before the current one: 0 is the place for a header.
func SeqNum(ctx *Tracing) uint64 { return 0 }
