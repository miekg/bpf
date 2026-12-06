package bpf

// Regs is the context of a kprobe or kretprobe (struct user_pt_regs).
// Function arguments are in X[0]..X[7]; a kretprobe's result is in X[0].
type Regs struct {
	X      [31]uint64
	Sp, Pc uint64
	Pstate uint64
}
