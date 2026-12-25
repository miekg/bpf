package compiler

import (
	"fmt"
	"go/ast"
	"go/types"
	"io"
	"strings"
	"text/tabwriter"
)

// A Directive is one //bpf: comment the compiler knows: what is written
// behind //bpf:, and what it is written above.
type Directive struct {
	Name string // xdp, as in //bpf:xdp
	Arg  string // what follows the name, if anything: "ingress|egress"
	On   string // "program", "map", "channel", "function", "type" or "package"

	// For a program: the context it takes, a type of package bpf, and
	// the name libbpf has for it, what SEC() is given in C. A program
	// that can be written with .s behind the name may sleep.
	Context  string
	Section  string
	Sleeping bool

	Help string // one line
}

// Directives is every //bpf: comment there is. The messages of the
// compiler, go2bpf -directives and the tests of the documentation are all
// made from it.
var Directives = []Directive{
	{Name: "xdp", On: "program", Context: "XDP", Section: "xdp", Help: "every packet a network interface receives, before the kernel's network stack"},
	{Name: "tc", Arg: "ingress|egress", On: "program", Context: "SKB", Section: "tc", Help: "the packets going in or out of a network interface, in the network stack"},
	{Name: "socket_filter", On: "program", Context: "SKB", Section: "socket", Help: "the packets a socket receives; says how much of each to keep"},
	{Name: "cgroup_skb", Arg: "ingress|egress", On: "program", Context: "SKB", Section: "cgroup_skb/ingress", Help: "the packets of the processes in a cgroup"},
	{Name: "cgroup_sock_addr", Arg: "hook", On: "program", Context: "SockAddr", Section: "cgroup/connect4", Help: "connect, bind and the like by the processes in a cgroup: connect4, bind6, sendmsg4, ..."},
	{Name: "sockops", On: "program", Context: "SockOps", Section: "sockops", Help: "the events in the life of the TCP connections of a cgroup"},
	{Name: "sk_msg", Arg: "map", On: "program", Context: "SkMsg", Section: "sk_msg", Help: "what the sockets in a map of sockets send"},
	{Name: "sk_lookup", On: "program", Context: "SkLookup", Section: "sk_lookup", Help: "picks the socket for a new connection or datagram"},
	{Name: "tracepoint", Arg: "group/name", On: "program", Context: "SyscallEnter, SyscallExit or a struct of your own", Section: "tracepoint/group/name", Help: "a tracepoint of the kernel"},
	{Name: "raw_tracepoint", Arg: "name", On: "program", Context: "RawTracepoint", Section: "raw_tp/name", Help: "a tracepoint, with the arguments as the kernel passes them"},
	{Name: "tp_btf", Arg: "name", On: "program", Context: "Tracing", Section: "tp_btf/name", Help: "a tracepoint, with arguments the verifier knows the types of"},
	{Name: "kprobe", Arg: "func", On: "program", Context: "Regs", Section: "kprobe/func", Help: "the start of a function of the kernel"},
	{Name: "kretprobe", Arg: "func", On: "program", Context: "Regs", Section: "kretprobe/func", Help: "the return of a function of the kernel"},
	{Name: "uprobe", Arg: "[path:]symbol", On: "program", Context: "Regs", Section: "uprobe", Sleeping: true, Help: "the start of a function of a program or library"},
	{Name: "uretprobe", Arg: "[path:]symbol", On: "program", Context: "Regs", Section: "uretprobe", Sleeping: true, Help: "the return of a function of a program or library"},
	{Name: "fentry", Arg: "func", On: "program", Context: "Tracing", Section: "fentry/func", Sleeping: true, Help: "the start of a function of the kernel, with typed arguments"},
	{Name: "fexit", Arg: "func", On: "program", Context: "Tracing", Section: "fexit/func", Sleeping: true, Help: "the return of a function of the kernel, with its arguments and result"},
	{Name: "lsm", Arg: "hook", On: "program", Context: "LSM", Section: "lsm/hook", Sleeping: true, Help: "a hook of the kernel's security framework; can deny"},
	{Name: "iter", Arg: "what", On: "program", Context: "Tracing", Section: "iter/what", Sleeping: true, Help: "runs for every task, file, ... the kernel has, when userland reads"},
	{Name: "perf_event", On: "program", Context: "PerfEvent", Section: "perf_event", Help: "each time a perf event fires: a sampling profiler"},

	{Name: "lru", On: "map", Help: "a full map drops what was used longest ago"},
	{Name: "percpu", On: "map", Help: "a value for every CPU, without contention; goes with lru and array"},
	{Name: "array", On: "map", Help: "a fixed number of slots, indexed by a uint32, all there from the start"},
	{Name: "lpm", On: "map", Help: "longest prefix match; the key starts with the length of the prefix"},
	{Name: "bloom", On: "map", Help: "a Bloom filter: a map[K]struct{} that is only added to and asked"},
	{Name: "queue", On: "channel", Help: "a queue that the kernel side can also read: first in, first out"},
	{Name: "stack", On: "channel", Help: "the same, last in, first out"},

	{Name: "kfunc", Arg: "[name]", On: "function", Help: "the function stands for a function of the kernel, of this name"},
	{Name: "global", On: "function", Help: "the kernel verifies the function once, on its own, not at every call"},
	{Name: "kernel", Arg: "name", On: "type", Help: "the struct is this struct of the kernel; go2bpf -kernel writes these"},
	{Name: "license", Arg: "X", On: "package", Help: "the licence of the programs, GPL if it is not said"},
}

// directive finds the directive of a name, with or without .s behind it.
func directive(name string) (Directive, bool) {
	name = strings.TrimSuffix(name, ".s")
	for _, d := range Directives {
		if d.Name == name {
			return d, true
		}
	}
	return Directive{}, false
}

// directivesOn gives the directives that go on a kind of thing, as they are
// written: "//bpf:lru, //bpf:percpu or //bpf:array".
func directivesOn(on string) string {
	var names []string
	for _, d := range Directives {
		if d.On == on {
			names = append(names, "//bpf:"+d.Name)
		}
	}
	return orList(names)
}

// didYouMean gives the directive, of those that go on one of these kinds
// of thing, that a misspelt one is closest to: " (did you mean //bpf:xdp?)"
// for xpd, or nothing.
func didYouMean(name string, on ...string) string {
	name = strings.TrimSuffix(name, ".s")
	best, bestDist := "", 3
	for _, d := range Directives {
		for _, o := range on {
			if dist := editDistance(name, d.Name); d.On == o && dist < bestDist {
				best, bestDist = d.Name, dist
			}
		}
	}
	if best == "" {
		return ""
	}
	return " (did you mean //bpf:" + best + "?)"
}

// editDistance counts the letters to add, drop, change or swap with the
// next to make b of a.
func editDistance(a, b string) int {
	prev2, prev := []int(nil), make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				cur[j] = min(cur[j], prev2[j-2]+1)
			}
		}
		prev2, prev = prev, cur
	}
	return prev[len(b)]
}

func orList(names []string) string {
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}

// contextOf gives the name of the context a function takes: XDP for a
// func(ctx *bpf.XDP) int, and "" for a function that is not of that shape.
func contextOf(sig *types.Signature) string {
	if sig.Recv() != nil || sig.Params().Len() != 1 || sig.Results().Len() > 1 {
		return ""
	}
	ptr, ok := types.Unalias(sig.Params().At(0).Type()).(*types.Pointer)
	if !ok {
		return ""
	}
	named, ok := types.Unalias(ptr.Elem()).(*types.Named)
	if !ok || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != BPFPkg {
		return ""
	}
	return named.Obj().Name()
}

// programsOf gives the directives of the programs that take a context:
// "//bpf:tc, //bpf:socket_filter or //bpf:cgroup_skb" for SKB.
func programsOf(context string) string {
	var names []string
	for _, d := range Directives {
		// LSM is another name for Tracing.
		if d.On == "program" && (d.Context == context || d.Context == "LSM" && context == "Tracing") {
			names = append(names, "//bpf:"+d.Name)
		}
	}
	return orList(names)
}

// checkContext reports a program whose directive and context do not go
// together, //bpf:xdp above a func(ctx *bpf.SKB) int, and says which do.
func (c *compiler) checkContext(decl *ast.FuncDecl, kind string) {
	d, ok := directive(kind)
	obj, _ := c.pkg.TypesInfo.Defs[decl.Name].(*types.Func)
	if !ok || obj == nil || strings.Contains(d.Context, " ") {
		return // a tracepoint: the context can be a struct of the program's own
	}
	have := contextOf(obj.Type().(*types.Signature))
	want := d.Context
	if want == "LSM" {
		want = "Tracing"
	}
	if have == "" || have == want {
		return
	}
	msg := fmt.Sprintf("//bpf:%s goes above a func(ctx *bpf.%s) int, and %s takes a *bpf.%s", d.Name, d.Context, decl.Name.Name, have)
	if for_ := programsOf(have); for_ != "" {
		msg += ", which is the context of " + for_
	}
	c.errorf(decl.Pos(), "%s", msg)
}

// untagged gives what to write above the functions of a package that look
// like programs and have no directive: one line for each.
func (c *compiler) untagged(files []*ast.File) []string {
	var out []string
	for _, file := range files {
		for _, decl := range file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || len(directives(fd.Doc)) > 0 {
				continue
			}
			obj, _ := c.pkg.TypesInfo.Defs[fd.Name].(*types.Func)
			if obj == nil {
				continue
			}
			if ctx := contextOf(obj.Type().(*types.Signature)); ctx != "" {
				if progs := programsOf(ctx); progs != "" {
					out = append(out, fmt.Sprintf("%s takes a *bpf.%s: write %s above it", fd.Name.Name, ctx, progs))
				}
			}
		}
	}
	return out
}

// PrintDirectives writes the table of all directives, for go2bpf
// -directives.
func PrintDirectives(w io.Writer) {
	tw := tabwriter.NewWriter(w, 0, 8, 2, ' ', 0)
	section := func(on, title, head string) {
		fmt.Fprintln(tw, title)
		if head != "" {
			fmt.Fprintln(tw, head)
		}
		for _, d := range Directives {
			if d.On != on {
				continue
			}
			name := "//bpf:" + d.Name
			if d.Arg != "" {
				name += " " + d.Arg
			}
			if on == "program" {
				ctx := "*bpf." + d.Context
				if strings.Contains(ctx, " ") {
					ctx = "*bpf.SyscallEnter, ... or your own"
				}
				fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", name, ctx, d.Section, d.Help)
			} else {
				fmt.Fprintf(tw, "  %s\t%s\n", name, d.Help)
			}
		}
		fmt.Fprintln(tw)
	}
	section("program", "Above a func(ctx *bpf.X) int, which makes it a program:", "  DIRECTIVE\tCONTEXT\tSEC() IN C\t")
	var sleepy []string
	for _, d := range Directives {
		if d.Sleeping {
			sleepy = append(sleepy, d.Name)
		}
	}
	fmt.Fprintf(tw, "  With .s behind the name, //bpf:lsm.s file_open, a program may sleep: %s.\n\n", strings.Join(sleepy, ", "))
	section("map", "Above a package-level map, var m = make(map[K]V, n), which is a hash map without one:", "")
	section("channel", "Above a package-level channel, var c = make(chan T, n), which is a ring buffer without one:", "")
	section("function", "Above another function:", "")
	section("type", "Above a struct type:", "")
	section("package", "Anywhere in the package:", "")
	tw.Flush()
}
