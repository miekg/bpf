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
// The kernel answers every query that comes in over UDP: with records, with
// "no such name", with "refused" for names outside the zones, with an error
// for what is not a proper query, and with "truncated" when the reply is
// too large for UDP. Only that last one involves this process: the client
// asks again over TCP, and TCP is served here, with the same code that
// filled the maps.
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

// objects puts replies in the kernel's maps.
type objects struct{ *Objects }

func (o objects) answer(q Question, a Answer) error { return o.Answers.Put(q, a) }
func (o objects) node(k NodeKey, n Node) error      { return o.Nodes.Put(k, n) }

// serve answers what does not go through the kernel side: queries over TCP,
// and over UDP the few packets it lets pass, or all of them on an interface
// it is not attached to.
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

	// Userland first, so that TCP is there before the kernel sends anyone
	// to it.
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
		total := u
		for _, n := range k {
			total += n
		}
		if total != last {
			last = total
			fmt.Printf("kernel: %d with records, %d without, %d no such name, %d by wildcard, %d refused, %d truncated, %d errors, %d dropped; userland: %d\n",
				k[Exact], k[Self], k[Below], k[Wild], k[Refused], k[Truncated], k[Failed], k[Dropped], u)
		}
	}
}
