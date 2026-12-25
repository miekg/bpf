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
//
//	//bpf:sockops
//	func life(ctx *bpf.SockOps) int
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

// Sock stands for a socket in a map of sockets,
//
//	var conns = make(map[Conn]*bpf.Sock, 1024)
//
// which is what sk_msg and sk_lookup programs work with. With //bpf:array
// the map is indexed by uint32 instead. A sockops program puts the socket
// of its connection in with conns[k] = ctx.Sock(), and userland can put in
// any socket it has. A program does not take a socket out: it names one by
// its key, to MsgRedirect or SkAssign.
type Sock struct{ id int }

// Sock is the socket of the connection a sockops program runs for. It can
// only be assigned to an entry of a map of sockets.
func (s *SockOps) Sock() *Sock { return &Sock{} }

// Verdicts of sk_msg and sk_lookup programs.
const (
	SkDrop = 0
	SkPass = 1
)

// SkMsg is the context of a //bpf:sk_msg program (struct sk_msg_md), which
// runs when a socket in a map of sockets sends data, before the data goes
// to the network. Addresses and RemotePort are in network byte order.
//
//	//bpf:sk_msg conns               conns is the map of sockets
//	func sent(ctx *bpf.SkMsg) int
type SkMsg struct {
	data, dataEnd uint64
	Family        uint32
	RemoteIP4     uint32
	LocalIP4      uint32
	RemoteIP6     [4]uint32
	LocalIP6      [4]uint32
	RemotePort    uint32
	LocalPort     uint32
	Size          uint32 // the length of the message
	_             uint32
	sk            uint64

	msg []byte // only used when running as plain Go
}

// NewSkMsg builds a context around a copy of a message, for running a
// program as plain Go.
func NewSkMsg(msg []byte) *SkMsg {
	return &SkMsg{Size: uint32(len(msg)), msg: append([]byte(nil), msg...)}
}

// Data returns the bytes being sent, or the first part of them: a long
// message can be spread over several buffers, of which this is the first.
// Size has the whole length. It is used like the packet of an XDP program.
func (m *SkMsg) Data() []byte { return m.msg }

// Ingress, as the flags of MsgRedirect, puts the data in the receive queue
// of the socket instead of having that socket send it.
const Ingress = 1

// MsgRedirect hands the data an sk_msg program is looking at to another
// socket in a map of sockets, and returns the verdict for the program to
// return: SkPass if there is a socket for key, SkDrop if not. With flags 0
// that socket sends the data to its peer; with Ingress the socket receives
// it, as if its peer had sent it.
func MsgRedirect[K comparable](ctx *SkMsg, m map[K]*Sock, key K, flags uint64) int {
	if m[key] == nil {
		return SkDrop
	}
	return SkPass
}

// SkLookup is the context of a //bpf:sk_lookup program (struct
// bpf_sk_lookup), which runs when the kernel looks for the socket that
// gets a new TCP connection, or a UDP datagram for an unconnected socket.
// The program can pick one itself with SkAssign, whatever address and port
// that socket is bound to. Addresses and RemotePort are in network byte
// order, LocalPort is not.
//
//	//bpf:sk_lookup
//	func steer(ctx *bpf.SkLookup) int
type SkLookup struct {
	sk             uint64
	Family         uint32
	Protocol       uint32
	RemoteIP4      uint32
	RemoteIP6      [4]uint32
	RemotePort     uint16
	_              uint16
	LocalIP4       uint32
	LocalIP6       [4]uint32
	LocalPort      uint32
	IngressIfindex uint32

	Picked *Sock // only used when running as plain Go: what SkAssign selected
}

// SkAssign selects the socket stored for key in a map of sockets as the
// one that gets the connection or datagram an sk_lookup program runs for.
// It returns 0, or a negative error: -2 (ENOENT) when there is no socket
// for key, and others when the socket does not fit what came in (another
// protocol, for example). The program then returns SkPass; with nothing
// selected the kernel's own lookup goes on as usual.
func SkAssign[K comparable](ctx *SkLookup, m map[K]*Sock, key K, flags uint64) int {
	if m[key] == nil {
		return -2
	}
	ctx.Picked = m[key]
	return 0
}
