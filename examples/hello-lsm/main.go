//go:build !bpf

package main

//go:generate go run github.com/miekg/bpf/cmd/go2bpf

import (
	"io"
	"log"
	"os"

	"github.com/miekg/bpf/rt"
)

func main() {
	objs, err := Load()
	if err != nil {
		log.Fatalf("load: %+v", err)
	}
	defer objs.Close()

	if err := objs.Attach(); err != nil {
		log.Fatal(err)
	}

	trace, err := rt.Trace()
	if err != nil {
		log.Fatal(err)
	}
	defer trace.Close()
	io.Copy(os.Stdout, trace)
}
