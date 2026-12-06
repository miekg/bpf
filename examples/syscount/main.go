//go:build !bpf

// Command syscount shows which processes make the most system calls.
package main

//go:generate go run github.com/miekg/bpf/cmd/go2bpf

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"os/signal"
	"sort"
	"time"
)

type row struct {
	pid   uint32
	comm  string
	calls uint64
}

func main() {
	objs, err := Load()
	if err != nil {
		log.Fatalf("load: %+v", err)
	}
	defer objs.Close()

	objs.Ignore.Store(uint32(os.Getpid()))

	tp, err := objs.AttachEnter()
	if err != nil {
		log.Fatal("attach: ", err)
	}
	defer tp.Close()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()

	seen := map[uint32]uint64{} // calls per process at the previous tick
	for {
		select {
		case <-stop:
			fmt.Printf("\n%d system calls in total\n", objs.Total.Load())
			return
		case <-tick.C:
		}

		// Each key comes with one Stat per CPU; add them up.
		var rows []row
		for pid, perCPU := range objs.Calls.All() {
			r := row{pid: pid}
			for _, s := range perCPU {
				r.calls += s.Calls
				// Only the CPU that saw the process first stored its
				// name; the name is as it was then.
				if s.Comm[0] != 0 {
					r.comm = string(bytes.TrimRight(s.Comm[:], "\x00"))
				}
			}
			delta := r.calls - seen[pid]
			seen[pid] = r.calls
			if r.calls = delta; delta > 0 {
				rows = append(rows, r)
			}
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].calls > rows[j].calls })

		fmt.Printf("\n%-8s %-16s %s\n", "PID", "COMM", "CALLS/S")
		for _, r := range rows[:min(10, len(rows))] {
			fmt.Printf("%-8d %-16s %d\n", r.pid, r.comm, r.calls)
		}
	}
}
