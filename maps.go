package bpf

// The maps an XDP program sends packets through. Each is declared as a
// package-level variable,
//
//	var ports = bpf.NewDevMap(64)
//
// filled in from userland, and used with its Redirect method:
//
//	return ports.Redirect(slot, bpf.XDPPass)
//
// Redirect returns XDPRedirect when the slot is in use, which the program
// then returns, and otherwise the fallback given (XDPAborted, XDPDrop,
// XDPPass or XDPTx).
//
// Run as plain Go, a slot is in use once Set has been called for it.

type redirectMap struct{ slots map[uint32]uint32 }

func (m *redirectMap) set(slot, v uint32) {
	if m.slots == nil {
		m.slots = map[uint32]uint32{}
	}
	m.slots[slot] = v
}

func (m *redirectMap) redirect(slot, fallback uint32) uint32 {
	if _, ok := m.slots[slot]; ok {
		return XDPRedirect
	}
	return fallback
}

// DevMap sends packets out of other network interfaces: every slot in use
// holds the index of one.
type DevMap struct{ redirectMap }

// NewDevMap returns a DevMap with n slots.
func NewDevMap(n int) DevMap { return DevMap{} }

// Redirect sends the packet out of the interface in the given slot.
func (m *DevMap) Redirect(slot, fallback uint32) uint32 { return m.redirect(slot, fallback) }

// Set fills a slot when the package runs as plain Go.
func (m *DevMap) Set(slot, ifindex uint32) { m.set(slot, ifindex) }

// CPUMap hands packets to other CPUs, where the kernel's network stack
// then handles them: slot n stands for CPU n and is in use once userland
// has given it a queue length.
type CPUMap struct{ redirectMap }

// NewCPUMap returns a CPUMap for the CPUs 0 to n-1.
func NewCPUMap(n int) CPUMap { return CPUMap{} }

// Redirect hands the packet to the given CPU.
func (m *CPUMap) Redirect(cpu, fallback uint32) uint32 { return m.redirect(cpu, fallback) }

// Set fills a slot when the package runs as plain Go.
func (m *CPUMap) Set(cpu, queueLen uint32) { m.set(cpu, queueLen) }

// XSKMap hands packets to AF_XDP sockets in userland: the slot is the
// receive queue the packet came in on, and holds the socket bound to it.
type XSKMap struct{ redirectMap }

// NewXSKMap returns an XSKMap for the receive queues 0 to n-1.
func NewXSKMap(n int) XSKMap { return XSKMap{} }

// Redirect hands the packet to the socket for the given receive queue.
func (m *XSKMap) Redirect(queue, fallback uint32) uint32 { return m.redirect(queue, fallback) }

// Set fills a slot when the package runs as plain Go.
func (m *XSKMap) Set(queue, fd uint32) { m.set(queue, fd) }
