package bpf

// Regs is the context of a kprobe or kretprobe (struct user_pt_regs).
// Function arguments are in X[0]..X[7]; a kretprobe's result is in X[0].
//
// It is the context of uprobes too, where the function is one of a program
// or a library.
//
//	//bpf:kprobe do_sys_openat2      the start of a kernel function
//	//bpf:kretprobe do_sys_openat2   its return
//	//bpf:uprobe /bin/bash:readline  the start of a function in userland
//	//bpf:uretprobe readline         its return; the path is given at attach
//	func enter(ctx *bpf.Regs) int
//
// The uprobes may sleep with .s behind the name: //bpf:uprobe.s.
type Regs struct {
	X      [31]uint64
	Sp, Pc uint64
	Pstate uint64
}
