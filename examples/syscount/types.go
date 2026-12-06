package main

// Stat is what the kernel keeps per process, once per CPU.
type Stat struct {
	Calls uint64
	Comm  [16]byte
}
