//go:build !bpf

// Command xdpdns is an authoritative DNS server that answers from the
// kernel.
//
//	xdpdns -i eth0 example.org.zone
//
// At startup it works out, with github.com/miekg/dns, the reply to every
// question the zones have an answer for, and what to say about every name
// that exists and about the names below it that do not. It puts all that in
// two maps. The XDP program in probe.go finds the reply for a query in the
// maps and sends it, before the packet reaches the network stack.
//
// What the kernel does not answer is passed up to an ordinary server in
// this process, which makes its replies with the same code: queries over
// TCP, replies that do not fit in a UDP packet, and queries that are wrong
// in some way.
package main

//go:generate go run github.com/miekg/bpf/cmd/go2bpf

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

var slow atomic.Uint64 // queries answered in userland

// serve answers the queries the kernel passed on.
func serve(w dns.ResponseWriter, r *dns.Msg) {
	slow.Add(1)
	m := reply(r)
	size := dns.MinMsgSize
	if opt := r.IsEdns0(); opt != nil {
		m.SetEdns0(UDPSize, opt.Do())
		if opt.Version() != 0 {
			m.Answer, m.Ns, m.Extra = nil, nil, m.Extra[len(m.Extra)-1:]
			m.Rcode = dns.RcodeBadVers
		}
		size = min(max(int(opt.UDPSize()), dns.MinMsgSize), UDPSize)
	}
	if w.RemoteAddr().Network() == "udp" {
		m.Truncate(size) // says "truncated" if it has to; the client then uses TCP
	}
	w.WriteMsg(m)
}

func main() {
	iface := flag.String("i", "", "network interface for the kernel side")
	addr := flag.String("addr", ":53", "address and port to serve on")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: xdpdns -i interface [-addr address] zonefile ...")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *iface == "" || flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}
	ifc, err := net.InterfaceByName(*iface)
	if err != nil {
		log.Fatal(err)
	}
	_, portName, err := net.SplitHostPort(*addr)
	if err != nil {
		log.Fatal(err)
	}
	port, err := strconv.ParseUint(portName, 10, 16)
	if err != nil {
		log.Fatalf("%s: the port must be a number", *addr)
	}
	for _, file := range flag.Args() {
		if err := load(file); err != nil {
			log.Fatal(err)
		}
	}

	// Userland first, so that nothing the kernel passes on is lost.
	dns.HandleFunc(".", serve)
	for _, network := range []string{"udp", "tcp"} {
		srv := &dns.Server{Addr: *addr, Net: network}
		up := make(chan error, 1)
		srv.NotifyStartedFunc = func() { up <- nil }
		go func() { up <- srv.ListenAndServe() }()
		if err := <-up; err != nil {
			log.Fatal(err)
		}
		defer srv.Shutdown()
	}

	objs, err := Load()
	if err != nil {
		log.Fatalf("load: %+v", err)
	}
	defer objs.Close()
	objs.Port.Store(uint16(port))
	names, replies, err := fill(objects{objs})
	if err != nil {
		log.Fatal(err)
	}
	l, err := objs.AttachServe(ifc.Index)
	if err != nil {
		log.Fatal("attach: ", err)
	}
	defer l.Close()
	fmt.Fprintf(os.Stderr, "serving %s on %s: %d names, %d replies in the kernel; interrupt to stop\n",
		strings.Join(sorted(), " "), *iface, names, replies)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var last uint64
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
		}
		k, u := objs.Served.Load(), slow.Load()
		if total := k[Exact] + k[Self] + k[Below] + k[Wild] + u; total != last {
			last = total
			fmt.Printf("answered in the kernel: %d with records, %d without, %d for names that do not exist, %d by wildcard; in userland: %d\n",
				k[Exact], k[Self], k[Below], k[Wild], u)
		}
	}
}
