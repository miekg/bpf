package main

// Addr is an IP address as 16 bytes. An IPv4 address is in the last four,
// the way net/netip's As16 has it.
type Addr [16]byte
