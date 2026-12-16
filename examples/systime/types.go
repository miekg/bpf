package main

// Usage is what the kernel keeps per process.
type Usage struct {
	Calls uint64 // system calls completed
	Ns    uint64 // time spent in them, in nanoseconds
}
