//go:build !bpf

// Command tcplife prints every TCP connection of the processes in a cgroup
// when it closes: how long it lasted and how much went over it. The cgroup
// defaults to the root, which is every process on the machine.
package main

//go:generate go run github.com/miekg/bpf/cmd/go2bpf

import (
	"encoding/binary"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"time"
)

// addr turns an address as the kernel has it into one that prints.
func addr(family uint32, a [4]uint32, port uint32) netip.AddrPort {
	var b [16]byte
	for i, w := range a {
		binary.NativeEndian.PutUint32(b[4*i:], w)
	}
	ip := netip.AddrFrom16(b)
	if family == 2 {
		ip = netip.AddrFrom4([4]byte(b[:4]))
	}
	return netip.AddrPortFrom(ip, uint16(port))
}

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
				addr(ev.Family, ev.Local, ev.LocalPort), addr(ev.Family, ev.Remote, ev.RemotePort),
				ev.Sent, ev.Received, time.Duration(ev.Ns).Round(time.Microsecond))
		case <-stop:
			if n := objs.Lost.Load(); n > 0 {
				fmt.Printf("%d events lost\n", n)
			}
			return
		}
	}
}
