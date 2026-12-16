// Package lsm attaches to hooks of the kernel's security framework, where
// the result of the program decides whether the operation goes ahead.
package lsm

import (
	"strings"

	"github.com/miekg/bpf/bpf"
)

//bpf:kernel file
type File struct {
	Inode *Inode `bpf:"f_inode"`
	Mode  uint32 `bpf:"f_mode"`
}

//bpf:kernel inode
type Inode struct {
	Ino uint64 `bpf:"i_ino"`
}

//bpf:kernel task_struct
type Task struct {
	Tgid int32
	Comm [16]byte
}

var (
	// How often each file was opened, kept with its inode.
	opened = map[*Inode]uint64{}

	Target uint32 // the process to watch; set by userland
	Deny   uint64 // the inode number that may not be opened
	Limit  uint64 // an inode may be opened this often

	Opens  uint64
	Denied uint64
	Ino    uint64
	Table  [4]uint64
	Slot   uint32 // an index into Table; out of range to make Open panic
)

// Open runs when a file is opened: int file_open(struct file *file)
//
//bpf:lsm file_open
func Open(ctx *bpf.LSM) int {
	task := bpf.CurrentTask[Task]()
	if uint32(task.Tgid) != Target {
		return 0
	}
	if !strings.HasPrefix(bpf.CString(task.Comm[:]), "compiler") {
		return 0
	}
	inode := bpf.Arg[File](ctx, 0).Inode
	Opens++
	Ino = inode.Ino
	opened[inode]++
	if inode.Ino == Deny {
		Denied++
		return bpf.EACCES
	}
	if Limit > 0 && opened[inode] > Limit {
		return bpf.EPERM
	}
	Table[Slot]++ // a panic refuses the operation
	return 0
}
