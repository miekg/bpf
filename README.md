# (e)BPF in _pure_ Go

> eBPF in C? What am I, a farmer?

Write the kernel side of an eBPF program in ordinary Go. `go2bpf` compiles it straight to eBPF instructions.
There is no C, no LLVM, nor clang.

Disclaimer: this was Claude generated, and I'm trying to work out how useful it is and what can be removed and
or added. See generated README-dev.md for more information.

Example in `examples/execsnoop`:

```sh
% go generate
go2bpf: wrote bpf_gen.go (1 programs, 2 maps)
% CGO_ENABLED=0 go build
% sudo ./execsnoop
```
