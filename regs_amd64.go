package bpf

// Regs is the context of a kprobe or kretprobe (struct pt_regs). Function
// arguments are in Di, Si, Dx, Cx, R8, R9; a kretprobe's result is in Ax.
type Regs struct {
	R15, R14, R13, R12, Bp, Bx, R11, R10 uint64
	R9, R8, Ax, Cx, Dx, Si, Di, OrigAx   uint64
	Ip, Cs, Flags, Sp, Ss                uint64
}
