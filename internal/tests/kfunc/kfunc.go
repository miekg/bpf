// Package kfunc calls functions of the kernel: one pair that hands out and
// takes back a reference to a task, and the kernel's number iterator.
package kfunc

import (
	"encoding/binary"

	"github.com/miekg/bpf/bpf"
)

//bpf:kernel task_struct
type task struct {
	Pid  int32
	Tgid int32
}

// The functions have bodies so that the package is ordinary Go; in BPF the
// body is not used.

//bpf:kfunc bpf_task_from_pid
func taskFromPid(pid int32) *task { return nil }

//bpf:kfunc bpf_task_release
func taskRelease(t *task) {}

// iterNum is the kernel's struct bpf_iter_num: eight bytes that are its
// business.
type iterNum struct{ opaque uint64 }

//bpf:kfunc
func bpf_iter_num_new(it *iterNum, start, end int32) int32 { return 0 }

//bpf:kfunc
func bpf_iter_num_next(it *iterNum) *int32 { return nil }

//bpf:kfunc
func bpf_iter_num_destroy(it *iterNum) {}

// Task returns the thread group of the process whose id is in the first four
// bytes of the packet, 0 if there is no such process.
//
//bpf:xdp
func Task(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	t := taskFromPid(int32(binary.LittleEndian.Uint32(pkt)))
	if t == nil {
		return 0
	}
	tgid := t.Tgid // a plain load: the verifier knows what t is
	taskRelease(t)
	return uint32(tgid)
}

// Held does the same as Task, and indexes the packet with a byte of the
// packet while it holds the task. That can panic, and the verifier only
// accepts it because the deferred release runs then too.
//
//bpf:xdp
func Held(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	t := taskFromPid(int32(binary.LittleEndian.Uint32(pkt)))
	if t == nil {
		return 0
	}
	defer taskRelease(t)
	return uint32(t.Tgid) + uint32(pkt[8+int(pkt[4])])
}

// Sum adds up the numbers from 0 up to the first byte of the packet times
// 1000, with a loop the verifier does not have to follow round by round.
//
//bpf:xdp
func Sum(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	n := int32(pkt[0]) * 1000

	var it iterNum
	bpf_iter_num_new(&it, 0, n)
	sum := uint32(0)
	for {
		p := bpf_iter_num_next(&it)
		if p == nil {
			break
		}
		sum += uint32(*p)
	}
	bpf_iter_num_destroy(&it)
	return sum
}
