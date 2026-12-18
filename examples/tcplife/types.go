package main

// Conn names one end of a TCP connection. The types here are declared in a
// file without a build tag because both sides use them.
type Conn struct {
	Family     uint32 // 2 for IPv4, 10 for IPv6
	LocalPort  uint32
	RemotePort uint32
	Local      [4]uint32 // the address as the kernel has it; IPv4 uses the first word
	Remote     [4]uint32
}

// Event is what the kernel sends when a connection closes.
type Event struct {
	Conn
	Sent     uint64 // bytes the other side acknowledged; the kernel counts the opening and the closing as one each
	Received uint64
	Ns       uint64 // how long the connection was established
}
