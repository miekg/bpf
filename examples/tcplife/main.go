//go:build !bpf

// Command tcplife prints every TCP connection of the processes in a cgroup
// when it closes: how long it lasted and how much went over it. The cgroup
// defaults to the root, which is every process on the machine.
package main

//go:generate go run github.com/miekg/bpf/cmd/go2bpf

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"time"
)

func main() {
	cgroup := "/sys/fs/cgroup"
	if len(os.Args) > 1 {
		cgroup = os.Args[1]
	}
	objs, err := Load()
	if err != nil {
		log.Fatalf("load: %+v", err)
	}
	defer objs.Close()

	l, err := objs.AttachLife(cgroup)
	if err != nil {
		log.Fatal("attach: ", err)
	}
	defer l.Close()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)

	fmt.Printf("%-28s %-28s %10s %10s %12s\n", "LOCAL", "REMOTE", "SENT", "RECEIVED", "LASTED")
	for {
		select {
		case ev := <-objs.Events:
			fmt.Printf("%-28s %-28s %10d %10d %12s\n",
				ev.Local, ev.Remote,
				ev.Sent, ev.Received, time.Duration(ev.Ns).Round(time.Microsecond))
		case <-stop:
			if n := objs.Lost.Load(); n > 0 {
				fmt.Printf("%d events lost\n", n)
			}
			return
		}
	}
}
