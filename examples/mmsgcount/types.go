package main

// The system calls that are counted.
const (
	Recvmmsg = iota
	Sendmmsg
)

// Key identifies one bar of the histogram: a system call and what it
// returned. Result is the number of messages received or sent in one call,
// or a negative errno when the call failed.
type Key struct {
	Call   uint32
	Result int32
}
