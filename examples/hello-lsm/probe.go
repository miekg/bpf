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
	Short shortname `bpf:"d_shortname"`
}

//bpf:kernel shortname_store
type shortname struct {
	String [40]byte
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
	name := f.Path.Dentry.Short.String
	bpf.Printf("File %s mask %x", &name, uint32(ctx.Args[1]))
	bpf.Printf("     opened by: %s", &comm)
	return 0
}
