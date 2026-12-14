# (e)BPF in _pure_ Go

> eBPF in C? What am I, a farmer?

Write the kernel side of an eBPF program in ordinary Go. `go2bpf` compiles it straight to eBPF instructions.
There is no C, no LLVM, nor clang. You need "go generate" and "go build".

You write a subset of Go, together with bpf annotations (ala build tags) and generate the eBPF program and
userland side (package `rt`). This loads the bpf program and communicates with the kernel.

> Disclaimer: this was Claude generated, and I'm trying to work out how useful it is and what can be removed and
> or added. See generated docs/README-dev.md for more information. I tried doing this my self last year, and
> even though I know a few things, writing a compiler and outputting an ELF object that could be loaded by bpf
> was beyond my ability - at least I got stuck doing so.

See the write up on [my bpf series](https://miek.nl/tags/bpf/).

Examples in `examples/`, for instance, `examples/execsnoop`:

```sh
% go generate
go2bpf: wrote zbpf.go (1 programs, 2 maps)
% CGO_ENABLED=0 go build
% sudo ./execsnoop
```

Here `go2bpf` generates Go code that uses cilium, the pipeline is: `go/types` → `go/ssa` → `cilium/ebpf/asm`.
Then `go build` builds everything and creates a single executable that you can run and does it all.

Why not:

- Plain [Go](https://go.dev)? Too big, has runtime, and doesn't (as of now) has eBPF as a target.
- [TinyGo](https://tinygo.org])? This [exists](https://pkg.go.dev/github.com/kyleseneker/tinybpf), as TinyGo (just
  like normal Go) adds a runtime, _tinybpf_ takes care of removing that again. Also LLVM included.
