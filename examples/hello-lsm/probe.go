//go:build bpf

package main

import "github.com/miekg/bpf/bpf"

//bpf:kernel file
type file struct {
	Path path `bpf:"f_path"`
}

//bpf:kernel path
type path struct {
	Dentry *dentry // matched to "dentry"
}

//bpf:kernel dentry
type dentry struct {
	Name qstr `bpf:"d_name"`
}

//bpf:kernel qstr
type qstr struct {
	Name *[40]byte // matched to "name", a pointer to the file name
}

// int file_permission(struct file *file, int mask)
//
//bpf:lsm file_permission
func file_permission(ctx *bpf.LSM) int {
	var comm [16]byte
	bpf.GetCurrentComm(&comm)

	uid := uint32(bpf.GetCurrentUidGid())
	if uid != 1000 {
		return 0
	}

	f := bpf.Arg[file](ctx, 0)
	name := *f.Path.Dentry.Name.Name
	bpf.Printf("File %s mask %x", &name, uint32(ctx.Args[1]))
	bpf.Printf("     opened by: %s", &comm)
	return 0
}
