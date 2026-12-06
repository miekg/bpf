// Package uprobe attaches to a function of a user-space program.
package uprobe

import "github.com/miekg/bpf/bpf"

var (
	Calls      uint64
	LastArg    uint64
	Returns    uint64
	LastResult uint64
)

// The first integer argument of a C function is in DI.
//
//bpf:uprobe target
func Enter(ctx *bpf.Regs) int {
	Calls++
	LastArg = ctx.Di
	return 0
}

// Its result is in AX when it returns.
//
//bpf:uretprobe target
func Exit(ctx *bpf.Regs) int {
	Returns++
	LastResult = ctx.Ax
	return 0
}
