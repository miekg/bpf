package bpf

// SKB is the context of TC and cgroup socket-buffer programs (struct
// __sk_buff). The exported fields can be read; TC programs may also set
// Mark, Priority, TCIndex, TCClassid and CB.
//
//	//bpf:tc ingress                 or egress: the packets of an interface
//	//bpf:cgroup_skb egress          or ingress: those of a cgroup
//	//bpf:socket_filter              those a socket receives
//	func shape(ctx *bpf.SKB) int
type SKB struct {
	Len            uint32
	PktType        uint32
	Mark           uint32
	QueueMapping   uint32
	Protocol       uint32 // EtherType, in network byte order
	VlanPresent    uint32
	VlanTCI        uint32
	VlanProto      uint32
	Priority       uint32
	IngressIfindex uint32
	Ifindex        uint32
	TCIndex        uint32
	CB             [5]uint32
	Hash           uint32
	TCClassid      uint32
	data, dataEnd  uint32
	NapiID         uint32
	Family         uint32
	RemoteIP4      uint32
	LocalIP4       uint32
	RemoteIP6      [4]uint32
	LocalIP6       [4]uint32
	RemotePort     uint32
	LocalPort      uint32
	dataMeta       uint32

	pkt []byte // only used when running as plain Go
}

// NewSKB builds a context around a copy of a packet, for running a program
// as plain Go. A TC program sees the packet from the Ethernet header on, a
// cgroup program from the IP header on.
func NewSKB(pkt []byte) *SKB {
	return &SKB{Len: uint32(len(pkt)), pkt: append([]byte(nil), pkt...)}
}

// Packet returns the packet bytes, like (*XDP).Packet.
func (s *SKB) Packet() Packet { return s.pkt }

// Verdicts of a TC program.
const (
	TCUnspec   = -1 // use the default action
	TCOk       = 0  // let the packet through
	TCShot     = 2  // drop it
	TCRedirect = 7  // after Redirect
)

// Verdicts of a cgroup program.
const (
	CgroupDeny  = 0
	CgroupAllow = 1
)

// SockAddr is the context of a cgroup socket address program, which runs
// when a process in the cgroup calls connect, bind or sendmsg (struct
// bpf_sock_addr). Addresses and ports are in network byte order. The
// program may rewrite UserIP4, UserIP6 and UserPort.
//
//	//bpf:cgroup_sock_addr connect4  or bind6, sendmsg4, getpeername6, ...
//	func connect(ctx *bpf.SockAddr) int
type SockAddr struct {
	UserFamily uint32
	UserIP4    uint32
	UserIP6    [4]uint32
	UserPort   uint32
	Family     uint32
	Type       uint32
	Protocol   uint32
	MsgSrcIP4  uint32
	MsgSrcIP6  [4]uint32
}

// PerfEvent is the context of a perf event program, which runs each time
// the event fires: for a CPU clock event, that is a sampling profiler.
//
//	//bpf:perf_event
//	func sample(ctx *bpf.PerfEvent) int
type PerfEvent struct {
	Regs         Regs // the interrupted registers
	SamplePeriod uint64
	Addr         uint64
}
