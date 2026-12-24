//go:build !bpf

// Command talkers shows which addresses send the most packets to an
// interface, IPv4 and IPv6:
//
//	talkers [-ignore 10.0.0.0/8] [-n 10] [interface]
//
// The kernel side counts in a map with a netip.Addr as its key; this side
// reads the same map, with the same type.
package main

//go:generate go run github.com/miekg/bpf/cmd/go2bpf

import (
	"cmp"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"time"
)

func main() {
	ignore := flag.String("ignore", "", "a network that is not counted, like 10.0.0.0/8")
	top := flag.Int("n", 10, "how many addresses to show")
	flag.Parse()
	name := "lo"
	if flag.NArg() > 0 {
		name = flag.Arg(0)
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

	// Text becomes an address here, where there is a parser for it, and
	// goes to the kernel as the value it is.
	if *ignore != "" {
		prefix, err := netip.ParsePrefix(*ignore)
		if err != nil {
			log.Fatal(err)
		}
		objs.Ignore.Store(prefix.Masked())
	}

	xdp, err := objs.AttachCount(iface.Index)
	if err != nil {
		log.Fatal("attach: ", err)
	}
	defer xdp.Close()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	type talker struct {
		addr netip.Addr
		Counter
	}
	for {
		select {
		case <-tick.C:
			var all []talker
			for addr, c := range objs.Talkers.All() {
				all = append(all, talker{addr, c})
			}
			slices.SortFunc(all, func(a, b talker) int {
				return cmp.Or(cmp.Compare(b.Packets, a.Packets), a.addr.Compare(b.addr))
			})
			fmt.Printf("--- %s: %d addresses\n", name, len(all))
			for _, t := range all[:min(len(all), *top)] {
				fmt.Printf("%-39s %10d packets %12d bytes\n", t.addr, t.Packets, t.Bytes)
			}
		case <-stop:
			return
		}
	}
}
