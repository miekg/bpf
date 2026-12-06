// Package cgroup hooks the connect system call of the processes in a cgroup.
package cgroup

import (
	"math/bits"

	"github.com/miekg/bpf/bpf"
)

var (
	Target   uint32 // process to watch; set by userland
	Connects uint64
	LastPort uint16
	LastIP   uint32
)

//bpf:cgroup_sock_addr connect4
func Connect(ctx *bpf.SockAddr) int {
	if uint32(bpf.GetCurrentPidTgid()>>32) != Target {
		return bpf.CgroupAllow
	}
	Connects++
	LastPort = bits.ReverseBytes16(uint16(ctx.UserPort))
	LastIP = bits.ReverseBytes32(ctx.UserIP4)
	return bpf.CgroupAllow
}
