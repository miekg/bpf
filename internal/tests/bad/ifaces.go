package bad

import (
	"errors"

	"github.com/miekg/bpf"
)

type ifShape interface{ area() uint32 }

type ifBox struct{ w, h uint32 }

func (b ifBox) area() uint32 { return b.w * b.h }

type ifNamer interface{ name() string }

type ifDog uint32

func (d ifDog) name() string { return "dog" }

// An error of its own type.
type ifErr struct{ code uint32 }

func (e *ifErr) Error() string { return "failed" }

var (
	ifKept  ifShape
	ifMoved = errors.New("moved")
)

func ifFail() error { return &ifErr{3} }

// Ifaces: what an interface cannot hold or be asked.
//
//bpf:xdp
func Ifaces(ctx *bpf.XDP) uint32 {
	var s ifShape = ifBox{2, 3} // a struct, and not its address
	sum := s.area()
	var n ifNamer = ifDog(1)
	sum += uint32(len(n.name())) // a string through an interface
	ifKept = s                   // in a package-level variable
	if ifFail() != nil {
		sum++
	}
	ifMoved = nil // an error variable that is assigned to
	if ifMoved != nil {
		sum++
	}
	return sum
}
