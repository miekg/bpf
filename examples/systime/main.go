//go:build !bpf

// Command systime shows which processes spend the most time in system calls,
// waiting included.
package main

//go:generate go run github.com/miekg/bpf/cmd/go2bpf

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"time"
)

type row struct {
	pid  int
	comm string
	Usage
}

func main() {
	objs, err := Load()
	if err != nil {
		log.Fatalf("load: %+v", err)
	}
	defer objs.Close()

	enter, err := objs.AttachEnter()
	if err != nil {
		log.Fatal("attach: ", err)
	}
	defer enter.Close()
	exit, err := objs.AttachExit()
	if err != nil {
		log.Fatal("attach: ", err)
	}
	defer exit.Close()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()

	seen := map[int]Usage{} // per process at the previous tick
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
		}

		// The kernel keeps the values with the tasks and has no list of
		// them: ask for each process there is.
		procs, _ := os.ReadDir("/proc")
		var rows []row
		for _, p := range procs {
			pid, err := strconv.Atoi(p.Name())
			if err != nil {
				continue
			}
			u, ok := objs.Usage.Process(pid)
			if !ok {
				continue
			}
			prev := seen[pid]
			seen[pid] = u
			if u.Calls == prev.Calls {
				continue
			}
			comm, _ := os.ReadFile("/proc/" + p.Name() + "/comm")
			rows = append(rows, row{pid, strings.TrimSpace(string(comm)), Usage{u.Calls - prev.Calls, u.Ns - prev.Ns}})
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].Ns > rows[j].Ns })

		fmt.Printf("\n%-8s %-16s %10s %12s\n", "PID", "COMM", "CALLS/S", "IN CALLS")
		for _, r := range rows[:min(10, len(rows))] {
			fmt.Printf("%-8d %-16s %10d %12s\n", r.pid, r.comm, r.Calls, time.Duration(r.Ns).Round(time.Microsecond))
		}
	}
}
