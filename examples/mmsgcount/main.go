//go:build !bpf

// Command mmsgcount counts calls to recvmmsg(2) and sendmmsg(2), and shows
// how many messages each call carried.
//
//	mmsgcount [-pid n] [-i interval]
//
// It prints a report every interval, and a last one when interrupted.
package main

//go:generate go run github.com/miekg/bpf/cmd/go2bpf

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/bpf/rt"
)

var names = map[uint32]string{Recvmmsg: "recvmmsg", Sendmmsg: "sendmmsg"}

func main() {
	pid := flag.Uint("pid", 0, "only count this process (default: all)")
	every := flag.Duration("i", 0, "print a report this often (default: only at the end)")
	flag.Parse()

	objs, err := Load()
	if err != nil {
		log.Fatalf("load: %+v", err)
	}
	defer objs.Close()
	objs.Only.Store(uint32(*pid))

	for _, attach := range []func() (interface{ Close() error }, error){
		func() (interface{ Close() error }, error) { return objs.AttachRecv() },
		func() (interface{ Close() error }, error) { return objs.AttachSend() },
	} {
		l, err := attach()
		if err != nil {
			log.Fatal("attach: ", err)
		}
		defer l.Close()
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	var tick <-chan time.Time
	if *every > 0 {
		t := time.NewTicker(*every)
		defer t.Stop()
		tick = t.C
	}
	fmt.Fprintln(os.Stderr, "counting recvmmsg and sendmmsg calls; interrupt to stop")

	seen := map[Key]uint64{} // the counts at the previous report
	for {
		done := false
		select {
		case <-stop:
			done = true
		case <-tick:
		}
		now := map[Key]uint64{}
		for k, perCPU := range objs.Results.All() {
			now[k] = rt.Sum(perCPU)
		}
		for _, call := range []uint32{Recvmmsg, Sendmmsg} {
			report(call, now, seen)
		}
		if done {
			return
		}
		seen = now
	}
}

// report prints what happened to one system call since the last report.
func report(call uint32, now, seen map[Key]uint64) {
	type bar struct {
		result int32
		n      uint64
	}
	var bars []bar
	var calls, failed, msgs, most uint64
	for k, n := range now {
		n -= seen[k]
		if k.Call != call || n == 0 {
			continue
		}
		bars = append(bars, bar{k.Result, n})
		calls += n
		if k.Result < 0 {
			failed += n
			continue
		}
		msgs += n * uint64(k.Result)
		most = max(most, n)
	}
	fmt.Printf("\n%s: %d calls", names[call], calls)
	if calls == 0 {
		fmt.Println()
		return
	}
	if ok := calls - failed; ok > 0 {
		fmt.Printf(", %d messages, %.1f messages per call", msgs, float64(msgs)/float64(ok))
	}
	fmt.Println()

	sort.Slice(bars, func(i, j int) bool { return bars[i].result < bars[j].result })
	header := false
	for _, b := range bars {
		if b.result < 0 {
			fmt.Printf("  failed: %-28v %d\n", syscall.Errno(-b.result), b.n)
			continue
		}
		if !header {
			fmt.Printf("  %8s  %10s\n", "MESSAGES", "CALLS")
			header = true
		}
		width := int(b.n * 40 / most)
		fmt.Printf("  %8d  %10d  %s\n", b.result, b.n, strings.Repeat("#", max(width, 1)))
	}
}
