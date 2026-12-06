package rt

import (
	"fmt"
	"unsafe"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// Line says that the instructions from index Insn on were compiled from the
// given source line.
type Line struct {
	Insn int
	File string
	Line int
	Text string
}

// Param is one machine-word parameter of a compiled function.
type Param struct {
	Name    string
	Pointer bool
}

// Func says that a function starts at instruction index Insn.
type Func struct {
	Insn   int
	Name   string
	Params []Param
}

// lineLayout mirrors the unexported fields of btf.Line.
type lineLayout struct {
	fileName   string
	line       string
	lineNumber uint32
	lineColumn uint32
}

// source turns a Line into what cilium/ebpf passes to the kernel as line
// info.
//
// The kernel only prints a source line when its file or line number differs
// from the previous record's, so those must be set. cilium/ebpf has no
// constructor for a btf.Line with a file and number (it only builds them
// when parsing an ELF file), so the fields are written directly and checked
// through the accessors. If a future version changes the struct, this falls
// back to a comment, which the kernel shows without line numbers.
func source(l Line) fmt.Stringer {
	if l.File == "" {
		return asm.Comment(l.Text)
	}
	var line btf.Line
	if unsafe.Sizeof(line) == unsafe.Sizeof(lineLayout{}) {
		*(*lineLayout)(unsafe.Pointer(&line)) = lineLayout{l.File, l.Text, uint32(l.Line), 1}
		if line.FileName() == l.File && line.Line() == l.Text && line.LineNumber() == uint32(l.Line) {
			return &line
		}
	}
	return asm.Comment(fmt.Sprintf("%s:%d: %s", l.File, l.Line, l.Text))
}

// Annotate attaches source lines and function names to a program's
// instructions. They are passed to the kernel when the program is loaded:
// the verifier then quotes the Go source line next to the instructions it
// complains about, and tools such as bpftool show function names.
func Annotate(insns asm.Instructions, lines []Line, funcs []Func) {
	for _, l := range lines {
		if l.Insn < 0 || l.Insn >= len(insns) {
			continue
		}
		insns[l.Insn] = insns[l.Insn].WithSource(source(l))
	}

	word := &btf.Int{Name: "long", Size: 8, Encoding: btf.Signed}
	pointer := &btf.Pointer{Target: &btf.Void{}}
	for _, f := range funcs {
		if f.Insn < 0 || f.Insn >= len(insns) {
			continue
		}
		proto := &btf.FuncProto{Return: word}
		for i, p := range f.Params {
			name := btfName(p.Name)
			if name == "" || name == "_" {
				name = fmt.Sprintf("arg%d", i)
			}
			var t btf.Type = word
			if p.Pointer {
				t = pointer
			}
			proto.Params = append(proto.Params, btf.FuncParam{Name: name, Type: t})
		}
		fn := &btf.Func{Name: btfName(f.Name), Type: proto, Linkage: btf.StaticFunc}
		insns[f.Insn] = btf.WithFuncMetadata(insns[f.Insn], fn)
	}
}
