// Command go2bpf compiles the //go:build bpf files of a Go package to eBPF
// and writes zbpf.go, the userland file that loads them.
//
// Usage:
//
//	go2bpf [-o file] [-elf file] [-dump] [dir]
//	go2bpf -kernel [-o file] [-pkg name] [-btf file] struct[:field,field...] ...
//
// The first form is meant to be run from a go:generate line in a file that
// is built without the bpf tag:
//
//	//go:generate go run github.com/miekg/bpf/cmd/go2bpf
//
// The second form writes Go declarations of kernel structs, for use with
// //bpf:kernel, from the type information of the running kernel:
//
//	go2bpf -kernel -o kernel.go task_struct:pid,tgid,comm,real_parent
package main

import (
	"flag"
	"fmt"
	"os"

	"path/filepath"

	"github.com/cilium/ebpf/btf"
	"github.com/miekg/bpf/compiler"
)

func main() {
	out := flag.String("o", "", "output file (default: "+compiler.GenName+" in the package directory)")
	dump := flag.Bool("dump", false, "print the eBPF assembly instead of writing the file")
	kernel := flag.Bool("kernel", false, "write Go declarations of the kernel structs named as arguments")
	pkg := flag.String("pkg", "main", "with -kernel: the package the declarations are for")
	btfFile := flag.String("btf", "", "with -kernel and -elf: read type information from this file instead of the running kernel")
	elfOut := flag.String("elf", "", "write an ELF object file, as clang makes from C, for libbpf, bpftool and other loaders, instead of the Go file")
	dirs := flag.Bool("directives", false, "print the //bpf: directives there are, and what each goes above")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: go2bpf [-o file] [-elf file] [-dump] [dir]")
		fmt.Fprintln(os.Stderr, "       go2bpf -kernel [-o file] [-pkg name] [-btf file] struct[:field,field...] ...")
		fmt.Fprintln(os.Stderr, "       go2bpf -directives")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *dirs {
		compiler.PrintDirectives(os.Stdout)
		return
	}
	if *kernel {
		kernelStructs(*out, *pkg, *btfFile, flag.Args())
		return
	}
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
				if r.Kfunc != "" {
					fmt.Printf("%s: instruction %d calls the kernel function %s\n", p.Name, r.Insn, r.Kfunc)
					continue
				}
				fmt.Printf("%s: instruction %d adds the offset of %v\n", p.Name, r.Insn, r.Fields)
			}
		}
		for _, p := range res.Progs {
			fmt.Printf("\nprogram %s (%s %s), %d instructions:\n%v", p.Name, p.Kind, p.Attach, len(p.Insns), p.Insns)
		}
		return
	}
	if *elfOut != "" {
		// The kernel's type information only helps here; without it the
		// Go declarations of kernel structs are taken at their word.
		var spec *btf.Spec
		if *btfFile != "" {
			if spec, err = btf.LoadSpec(*btfFile); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		} else {
			spec, _ = btf.LoadKernelSpec()
		}
		obj, err := res.ELF(spec)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := os.WriteFile(*elfOut, obj, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "go2bpf: wrote %s (%d programs, %d maps)\n", *elfOut, len(res.Progs), len(res.Maps))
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

// kernelStructs writes Go declarations of the kernel structs in want to the
// file out, or to standard output.
func kernelStructs(out, pkg, btfFile string, want []string) {
	if len(want) == 0 {
		flag.Usage()
		os.Exit(2)
	}
	var (
		spec *btf.Spec
		err  error
	)
	if btfFile != "" {
		spec, err = btf.LoadSpec(btfFile)
	} else if spec, err = btf.LoadKernelSpec(); err != nil {
		err = fmt.Errorf("the type information of the running kernel (CONFIG_DEBUG_INFO_BTF): %w", err)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "go2bpf:", err)
		os.Exit(1)
	}
	src, err := compiler.KernelStructs(spec, pkg, want)
	if err != nil {
		fmt.Fprintln(os.Stderr, "go2bpf:", err)
		os.Exit(1)
	}
	if out == "" {
		os.Stdout.Write(src)
		return
	}
	if err := os.WriteFile(out, src, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "go2bpf:", err)
		os.Exit(1)
	}
}
