//go:build !bpf

// Command portrange is an echo server with one listening socket that
// answers on a whole range of ports, 7000 to 7099 unless two other ports
// are given. Try it with
//
//	nc 127.0.0.1 7042
package main

//go:generate go run github.com/miekg/bpf/cmd/go2bpf

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
)

func main() {
	first, last := 7000, 7099
	if len(os.Args) == 3 {
		first, _ = strconv.Atoi(os.Args[1])
		last, _ = strconv.Atoi(os.Args[2])
	}

	// The one socket. Go's listeners speak multipath TCP by default, and
	// the kernel does not take such a socket in a map of sockets.
	var lc net.ListenConfig
	lc.SetMultipathTCP(false)
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()

	objs, err := Load()
	if err != nil {
		log.Fatalf("load: %+v", err)
	}
	defer objs.Close()
	if err := objs.Listeners.Put(0, ln.(*net.TCPListener)); err != nil {
		log.Fatal("put the listener in the map: ", err)
	}
	objs.First.Store(uint32(first))
	objs.Last.Store(uint32(last))

	// From here on connections to the range arrive at ln.
	l, err := objs.AttachSteer()
	if err != nil {
		log.Fatal("attach: ", err)
	}
	defer l.Close()
	fmt.Printf("listening on %s, and answering on ports %d to %d\n", ln.Addr(), first, last)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				// The local address is the one the client asked for.
				fmt.Printf("%s connected to %s\n", c.RemoteAddr(), c.LocalAddr())
				io.Copy(c, c)
			}()
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	<-stop
	fmt.Printf("\n%d connections steered\n", objs.Steered.Load())
}
