# (e)BPF in _pure_ Go

> eBPF in C? What am I, a farmer?

Write the kernel side of an eBPF program in ordinary Go. `go2bpf` compiles it straight to eBPF instructions.
There is no C, no LLVM, nor clang.

Disclaimer: this was Claude generated, and I'm trying to work out how useful it is and what can be removed and
or added. See generated docs/README-dev.md for more information. I tried doing this my self last year, and
even though I know a few things, writing a compiler and outputting an ELF object that could be loaded by bpf
was beyond my ability.

Examples in `examples/`, for instance, `examples/execsnoop`:

```sh
% go generate
go2bpf: wrote zbpf.go (1 programs, 2 maps)
% CGO_ENABLED=0 go build
% sudo ./execsnoop
```
