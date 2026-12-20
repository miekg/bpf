// Kernel structs, written by go2bpf -kernel from the kernel's type information:
//
//	go2bpf -kernel task_struct:pid,tgid,comm,real_parent,mm mm_struct:start_stack
//
// Only the names and types of the fields matter. Where a field is in the struct
// is looked up in the running kernel when a program is loaded, so fields that
// are not used can be deleted.
//
// A pointer to a struct that was not asked for is a uint64 here, with the name
// of the struct behind it. To follow such a pointer, add that struct to the
// command (dentry:d_name for the fields d_name of struct dentry) and it
// becomes a pointer to it.

//go:build bpf

package kernelgen

// TaskStruct is the kernel's struct task_struct.
//
//bpf:kernel task_struct
type TaskStruct struct {
	Pid        int32
	Tgid       int32
	Comm       [16]byte
	RealParent *TaskStruct
	Mm         *MmStruct
}

// MmStruct is the kernel's struct mm_struct.
//
//bpf:kernel mm_struct
type MmStruct struct {
	StartStack uint64
}
