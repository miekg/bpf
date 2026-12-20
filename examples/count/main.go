//go:build !bpf

package main

//go:generate go run github.com/miekg/bpf/cmd/go2bpf

import (
	"fmt"
	"log"
	"time"
)

func main() {
	objs, err := Load()
	if err != nil {
		log.Fatalf("load: %+v", err)
	}
	defer objs.Close()

	if err := objs.Attach(); err != nil {
		log.Fatal("attach: ", err)
	}

	time.Sleep(5 * time.Second)
	for pid, n := range objs.Calls.All() {
		fmt.Println(pid, n)
	}
}
