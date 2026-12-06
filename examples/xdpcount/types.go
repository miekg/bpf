package main

// Proto identifies a kind of packet.
type Proto struct {
	EtherType uint16
	IPProto   uint8
}

// Counter is the per-protocol total.
type Counter struct {
	Packets uint64
	Bytes   uint64
}
