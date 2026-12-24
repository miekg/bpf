//go:build bpf

package main

import "github.com/miekg/bpf"

// The way from a file to its name goes through four structs of the kernel:
// file, path, dentry and qstr. go2bpf writes all four, from the type
// information of the kernel it runs on, with
//
//	go2bpf -kernel file:f_path path:dentry dentry:d_name qstr:name
//
// naming a struct for every pointer that is to be followed. What is below
// is that with shorter names, a tag where a field got another name, and the
// name in qstr as a pointer to bytes, which is what %s wants, where go2bpf
// writes a pointer it knows no more of as a uint64.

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
	name := f.Path.Dentry.Name.Name
	bpf.Printf("File %s mask %x", name, uint32(ctx.Args[1]))
	bpf.Printf("     opened by: %s", &comm)
	return 0
}
