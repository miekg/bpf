// Command go2bpf compiles the //go:build bpf files of a Go package to eBPF
// and writes bpf_gen.go, the userland file that loads them.
//
// Usage:
//
//	go2bpf [-o file] [-dump] [dir]
//
// It is meant to be run from a go:generate line in a file that is built
// without the bpf tag:
//
//	//go:generate go run github.com/miekg/bpf/cmd/go2bpf
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/miekg/bpf/compiler"
)

func main() {
	out := flag.String("o", "", "output file (default: "+compiler.GenName+" in the package directory)")
	dump := flag.Bool("dump", false, "print the eBPF assembly instead of writing the file")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: go2bpf [-o file] [-dump] [dir]")
		flag.PrintDefaults()
	}
	flag.Parse()
	dir := "."
	if flag.NArg() > 0 {
		dir = flag.Arg(0)
	}

	res, err := compiler.Compile(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *dump {
		for _, m := range res.Maps {
			fmt.Printf("map %s: %v key=%d value=%d max=%d\n", m.Name, m.Type, m.KeySize, m.ValueSize, m.MaxEntries)
		}
		for _, g := range res.Globals {
			fmt.Printf("var %s: offset %d, %d bytes\n", g.Name, g.Offset, g.Size)
		}
		for _, p := range res.Progs {
			for _, r := range p.Relos {
				fmt.Printf("%s: instruction %d adds the offset of %v\n", p.Name, r.Insn, r.Fields)
			}
		}
		for _, p := range res.Progs {
			fmt.Printf("\nprogram %s (%s %s), %d instructions:\n%v", p.Name, p.Kind, p.Attach, len(p.Insns), p.Insns)
		}
		return
	}
	src, err := res.Generate()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *out == "" {
		*out = filepath.Join(dir, compiler.GenName)
	}
	if err := os.WriteFile(*out, src, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "go2bpf: wrote %s (%d programs, %d maps)\n", *out, len(res.Progs), len(res.Maps))
}
