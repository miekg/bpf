//go:build !bpf

// Command hello prints a line whenever a process is created. It is the
// classic first BPF program:
//
//	BPF(text='int kprobe__sys_clone(void *ctx) { bpf_trace_printk("Hello, World!\\n"); return 0; }').trace_print()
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

	tp, err := objs.AttachHello()
	if err != nil {
		log.Fatal("attach: ", err)
	}
	defer tp.Close()

	trace, err := rt.Trace()
	if err != nil {
		log.Fatal(err)
	}
	defer trace.Close()
	io.Copy(os.Stdout, trace)
}
