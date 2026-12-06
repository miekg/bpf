//go:build !bpf

// Command xdpcount counts the packets arriving on an interface by protocol.
package main

//go:generate go run github.com/miekg/bpf/cmd/go2bpf

import (
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"time"
)

func main() {
	name := "lo"
	if len(os.Args) > 1 {
		name = os.Args[1]
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		log.Fatal(err)
	}

	objs, err := Load()
	if err != nil {
		log.Fatalf("load: %+v", err)
	}
	defer objs.Close()

	xdp, err := objs.AttachCount(iface.Index)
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
			fmt.Printf("--- %s\n", name)
			for proto, c := range objs.Packets.All() {
				fmt.Printf("ethertype %#04x ip proto %-3d %8d packets %10d bytes\n",
					proto.EtherType, proto.IPProto, c.Packets, c.Bytes)
			}
		case <-stop:
			return
		}
	}
}
