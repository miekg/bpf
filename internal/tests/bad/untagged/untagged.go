// Package untagged has programs without their directives: the compiler
// says what to write above them.
package untagged

import "github.com/miekg/bpf"

func count(ctx *bpf.XDP) int { return bpf.XDPPass }

func shape(ctx *bpf.SKB) int { return int(ctx.Len) }

func helper(a, b int) int { return a + b }
