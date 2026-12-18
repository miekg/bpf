//go:build !bpf

// Command tasks lists the processes on the machine by how often they were
// switched off the CPU, straight from the kernel's own list of tasks:
// nothing is read from /proc. With -t it lists every thread.
package main

//go:generate go run github.com/miekg/bpf/cmd/go2bpf

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"sort"

	"github.com/miekg/bpf/rt"
)

func main() {
	objs, err := Load()
	if err != nil {
		log.Fatalf("load: %+v", err)
	}
	defer objs.Close()
	objs.Threads.Store(len(os.Args) > 1 && os.Args[1] == "-t")

	// Every Open is a new run over all tasks.
	r, err := objs.OpenTasks()
	if err != nil {
		log.Fatal("open: ", err)
	}
	defer r.Close()

	var all []Task
	for t := range rt.Records[Task](r, &err) {
		all = append(all, t)
	}
	if err != nil {
		log.Fatal("read: ", err)
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].Voluntary+all[i].Involuntary > all[j].Voluntary+all[j].Involuntary
	})

	fmt.Printf("%-8s %-8s %-8s %-16s %12s %12s\n", "PID", "TGID", "PPID", "COMM", "WAITED", "PREEMPTED")
	for i, t := range all {
		if i == 20 {
			fmt.Printf("... and %d more\n", len(all)-i)
			break
		}
		comm, _, _ := bytes.Cut(t.Comm[:], []byte{0})
		fmt.Printf("%-8d %-8d %-8d %-16s %12d %12d\n", t.Pid, t.Tgid, t.PPid, comm, t.Voluntary, t.Involuntary)
	}
}
