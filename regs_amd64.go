package bpf

// Regs is the context of a kprobe or kretprobe (struct pt_regs). Function
// arguments are in Di, Si, Dx, Cx, R8, R9; a kretprobe's result is in Ax.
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
	R15, R14, R13, R12, Bp, Bx, R11, R10 uint64
	R9, R8, Ax, Cx, Dx, Si, Di, OrigAx   uint64
	Ip, Cs, Flags, Sp, Ss                uint64
}
