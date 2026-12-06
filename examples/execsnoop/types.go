package main

// Event is what the kernel sends for every execve. It is declared in a file
// without a build tag because both sides use it.
type Event struct {
	Pid  uint32
	PPid uint32
	Uid  uint32
	Comm [16]byte
	File [64]byte
}
