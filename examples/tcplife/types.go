package main

import "net/netip"

// Conn names a TCP connection by its two ends. The types here are declared
// in a file without a build tag because both sides use them, the addresses
// included: a netip.AddrPort is the same value in the kernel and here.
type Conn struct {
	Local, Remote netip.AddrPort
}

// Event is what the kernel sends when a connection closes.
type Event struct {
	Conn
	Sent     uint64 // bytes the other side acknowledged; the kernel counts the opening and the closing as one each
	Received uint64
	Ns       uint64 // how long the connection was established
}
