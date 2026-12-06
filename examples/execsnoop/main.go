//go:build !bpf

// Command execsnoop prints every program started on the machine.
package main

//go:generate go run github.com/miekg/bpf/cmd/go2bpf

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"os/signal"
)

func str(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func main() {
	objs, err := Load()
	if err != nil {
		log.Fatalf("load: %+v", err)
	}
	defer objs.Close()

	// Package-level variables of the kernel side are shared memory.
	objs.Quiet.Store(len(os.Args) > 1 && os.Args[1] == "-q")

	tp, err := objs.AttachExecve()
	if err != nil {
		log.Fatal("attach: ", err)
	}
	defer tp.Close()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)

	fmt.Printf("%-8s %-8s %-6s %-16s %s\n", "PID", "PPID", "UID", "COMM", "FILE")
loop:
	for {
		select {
		case ev := <-objs.Events:
			fmt.Printf("%-8d %-8d %-6d %-16s %s\n", ev.Pid, ev.PPid, ev.Uid, str(ev.Comm[:]), str(ev.File[:]))
		case <-stop:
			break loop
		}
	}

	fmt.Printf("\n%d executions seen, %d events lost; per uid:\n", objs.Total.Load(), objs.Lost.Load())
	for uid, n := range objs.Execs.All() {
		fmt.Printf("  %d: %d\n", uid, n)
	}
}
