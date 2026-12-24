//go:build !bpf

// Command xdpblock drops the packets that arrive on an interface from the
// given addresses, and shows how many it dropped:
//
//	xdpblock eth0 192.0.2.7 2001:db8::7
package main

//go:generate go run github.com/miekg/bpf/cmd/go2bpf

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"time"
)

func main() {
	if len(os.Args) < 3 {
		log.Fatal("usage: xdpblock interface address...")
	}
	iface, err := net.InterfaceByName(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}

	objs, err := Load()
	if err != nil {
		log.Fatalf("load: %+v", err)
	}
	defer objs.Close()

	for _, arg := range os.Args[2:] {
		ip, err := netip.ParseAddr(arg)
		if err != nil {
			log.Fatal(err)
		}
		// An IPv4 address is one, however it was written: the kernel
		// side makes an IPv4 address of an IPv4 packet.
		ip = ip.Unmap()
		// In the table first: a packet that the filter says "probably"
		// about must find it there.
		if err := objs.Blocked.Put(ip, 0); err != nil {
			log.Fatal(err)
		}
		if err := objs.Maybe.Add(ip); err != nil {
			log.Fatal(err)
		}
	}

	xdp, err := objs.AttachEntry(iface.Index)
	if err != nil {
		log.Fatal("attach: ", err)
	}
	defer xdp.Close()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			fmt.Printf("--- %s\n", iface.Name)
			for a, n := range objs.Blocked.All() {
				fmt.Printf("%-40s %10d packets dropped\n", a, n)
			}
		case <-stop:
			return
		}
	}
}
