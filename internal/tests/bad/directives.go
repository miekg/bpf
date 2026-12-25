package bad

import "github.com/miekg/bpf"

// The directive of one kind of program above a function with the context
// of another.
//
//bpf:xdp
func dirContext(ctx *bpf.SKB) int { return int(ctx.Len) }

// A directive for maps above a function, and one that is not there at all.
//
//bpf:lru
func dirMap(ctx *bpf.XDP) int { return 0 }

//bpf:xpd
func dirTypo(ctx *bpf.XDP) int { return 0 }

// A directive for programs above a map.
//
//bpf:xdp
var dirSeen = make(map[uint32]uint32, 8)

func dirUse() uint32 { return dirSeen[0] }
