package compiler

import (
	"bytes"
	"errors"
	"fmt"
	"go/format"
	"go/token"
	"strings"
	"unicode"

	"github.com/cilium/ebpf/btf"
)

// KernelStructs writes Go declarations of kernel structs, marked
// //bpf:kernel, from the kernel's type information: the mirror structs that
// one otherwise types in by hand.
//
// Each of want names a struct or union of the kernel, optionally followed by
// a colon and the fields to include, separated by commas:
//
//	task_struct:pid,tgid,comm,real_parent
//	mm_struct
//
// Without a list, every field that has a Go equivalent is included. A field
// that is a pointer to one of the other structs asked for becomes a pointer
// to its Go type, and a field that holds one of them becomes that type;
// other pointers become uint64. Bitfields, structs that were not asked for,
// and types Go has no equivalent of are left out.
//
// The result is a complete Go file for package pkg, for the bpf build tag.
func KernelStructs(spec *btf.Spec, pkg string, want []string) ([]byte, error) {
	type request struct {
		kernel, goName string
		fields         []string
		members        []btf.Member
		union          bool
	}
	var reqs []*request
	byKernel := map[string]*request{}
	goNames := map[string]bool{}
	for _, w := range want {
		name, list, listed := strings.Cut(w, ":")
		name = strings.TrimSpace(name)
		if name == "" || byKernel[name] != nil {
			return nil, fmt.Errorf("%q: want a struct name, once, optionally followed by :field,field", w)
		}
		r := &request{kernel: name, goName: unique(camel(name), goNames)}
		if listed {
			for f := range strings.SplitSeq(list, ",") {
				if f = strings.TrimSpace(f); f != "" {
					r.fields = append(r.fields, f)
				}
			}
			if len(r.fields) == 0 {
				return nil, fmt.Errorf("%q: no fields after the colon", w)
			}
		}
		candidates, err := spec.AnyTypesByName(name)
		if err != nil && !errors.Is(err, btf.ErrNotFound) {
			return nil, fmt.Errorf("kernel struct %s: %w", name, err)
		}
		found := false
		for _, t := range candidates {
			switch t := t.(type) {
			case *btf.Struct:
				r.members, found = t.Members, true
			case *btf.Union:
				r.members, r.union, found = t.Members, true, true
			}
			if found {
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("the kernel has no struct or union named %s", name)
		}
		reqs = append(reqs, r)
		byKernel[name] = r
	}

	// goType is the Go type for a kernel type, a note for a comment, and
	// whether there is one at all.
	var goType func(t btf.Type) (string, string, bool)
	goType = func(t btf.Type) (string, string, bool) {
		switch u := btf.UnderlyingType(t).(type) {
		case *btf.Int:
			switch {
			case u.Encoding == btf.Bool && u.Size == 1:
				return "bool", "", true
			case u.Encoding == btf.Char && u.Size == 1:
				return "byte", "", true
			case u.Size != 1 && u.Size != 2 && u.Size != 4 && u.Size != 8:
				return "", "", false
			case u.Encoding == btf.Signed:
				return fmt.Sprintf("int%d", 8*u.Size), "", true
			}
			return fmt.Sprintf("uint%d", 8*u.Size), "", true
		case *btf.Enum:
			if u.Size != 1 && u.Size != 2 && u.Size != 4 && u.Size != 8 {
				return "", "", false
			}
			note := "enum"
			if u.Name != "" {
				note = "enum " + u.Name
			}
			if u.Signed {
				return fmt.Sprintf("int%d", 8*u.Size), note, true
			}
			return fmt.Sprintf("uint%d", 8*u.Size), note, true
		case *btf.Pointer:
			switch target := btf.UnderlyingType(u.Target).(type) {
			case *btf.Struct:
				if r := byKernel[target.Name]; r != nil {
					return "*" + r.goName, "", true
				}
				if target.Name != "" {
					return "uint64", "struct " + target.Name + " *", true
				}
			case *btf.Union:
				if r := byKernel[target.Name]; r != nil {
					return "*" + r.goName, "", true
				}
			case *btf.Fwd:
				return "uint64", target.Name + " *", true
			case *btf.FuncProto:
				return "uint64", "a function", true
			}
			return "uint64", "a pointer", true
		case *btf.Array:
			elem, note, ok := goType(u.Type)
			if !ok || u.Nelems == 0 || strings.HasPrefix(elem, "*") {
				return "", "", false
			}
			if _, isStruct := btf.UnderlyingType(u.Type).(*btf.Struct); isStruct {
				return "", "", false // the compiler takes arrays of integers only
			}
			if elem == "uint8" {
				elem = "byte" // most arrays of them are text
			}
			return fmt.Sprintf("[%d]%s", u.Nelems, elem), note, true
		case *btf.Struct:
			if r := byKernel[u.Name]; r != nil && u.Name != "" {
				return r.goName, "", true
			}
		case *btf.Union:
			if r := byKernel[u.Name]; r != nil && u.Name != "" {
				return r.goName, "", true
			}
		}
		return "", "", false
	}

	// flatten lists the fields of a struct as C sees them: those of
	// anonymous structs and unions inside it are its own.
	var flatten func(ms []btf.Member, out []btf.Member) []btf.Member
	flatten = func(ms []btf.Member, out []btf.Member) []btf.Member {
		for _, m := range ms {
			if m.Name == "" {
				out = flatten(members(m.Type), out)
				continue
			}
			out = append(out, m)
		}
		return out
	}

	var b bytes.Buffer
	fmt.Fprintf(&b, "// Kernel structs, written by go2bpf -kernel from the kernel's type information:\n//\n")
	fmt.Fprintf(&b, "//\tgo2bpf -kernel %s\n//\n", strings.Join(want, " "))
	fmt.Fprintf(&b, "// Only the names and types of the fields matter. Where a field is in the struct\n")
	fmt.Fprintf(&b, "// is looked up in the running kernel when a program is loaded, so fields that\n")
	fmt.Fprintf(&b, "// are not used can be deleted.\n\n")
	fmt.Fprintf(&b, "//go:build bpf\n\npackage %s\n", pkg)
	for _, r := range reqs {
		all := flatten(r.members, nil)
		byName := map[string]btf.Member{}
		for _, m := range all {
			if _, dup := byName[m.Name]; !dup {
				byName[m.Name] = m
			}
		}
		chosen := all
		if r.fields != nil {
			chosen = nil
			for _, f := range r.fields {
				m, ok := byName[f]
				if !ok {
					return nil, fmt.Errorf("kernel struct %s has no field %s on this kernel", r.kernel, f)
				}
				chosen = append(chosen, m)
			}
		}
		kind := "struct"
		if r.union {
			kind = "union"
		}
		fmt.Fprintf(&b, "\n// %s is the kernel's %s %s.\n//\n//bpf:kernel %s\ntype %s struct {\n", r.goName, kind, r.kernel, r.kernel, r.goName)
		used := map[string]bool{}
		skipped := 0
		for _, m := range chosen {
			typ, note, ok := goType(m.Type)
			switch {
			case m.BitfieldSize != 0:
				ok, note = false, "a bitfield"
			case !ok:
				note = "a type with no Go equivalent here"
				switch u := btf.UnderlyingType(m.Type).(type) {
				case *btf.Struct:
					note = "a struct " + u.Name + "; ask for it too"
				case *btf.Union:
					note = "a union " + u.Name + "; ask for it too"
				}
			}
			if !ok {
				if r.fields != nil {
					return nil, fmt.Errorf("kernel field %s.%s cannot be read: it is %s", r.kernel, m.Name, note)
				}
				skipped++
				continue
			}
			field := unique(camel(m.Name), used)
			fmt.Fprintf(&b, "\t%s %s", field, typ)
			if snake(field) != m.Name {
				fmt.Fprintf(&b, " `bpf:%q`", m.Name)
			}
			if note != "" {
				fmt.Fprintf(&b, " // %s", note)
			}
			fmt.Fprintln(&b)
		}
		if skipped > 0 {
			fmt.Fprintf(&b, "\n\t// Left out: %d fields that are bitfields, structs that were not asked\n\t// for, or of a type with no Go equivalent.\n", skipped)
		}
		fmt.Fprintf(&b, "}\n")
	}
	src, err := format.Source(b.Bytes())
	if err != nil {
		return nil, fmt.Errorf("internal error: generated code does not parse: %w", err)
	}
	return src, nil
}

// members returns the fields of a struct or union type.
func members(t btf.Type) []btf.Member {
	switch t := btf.UnderlyingType(t).(type) {
	case *btf.Struct:
		return t.Members
	case *btf.Union:
		return t.Members
	}
	return nil
}

// camel turns a kernel name into an exported Go name: task_struct becomes
// TaskStruct.
func camel(s string) string {
	var b strings.Builder
	up := true
	for _, r := range s {
		switch {
		case r == '_':
			up = true
		case !unicode.IsLetter(r) && !unicode.IsDigit(r):
			up = true
		case up:
			b.WriteRune(unicode.ToUpper(r))
			up = false
		default:
			b.WriteRune(r)
		}
	}
	name := b.String()
	if name == "" || unicode.IsDigit(rune(name[0])) {
		name = "F" + name
	}
	if token.IsKeyword(name) {
		name += "_"
	}
	return name
}

// unique returns name, changed if needed to differ from those in used, and
// records it there.
func unique(name string, used map[string]bool) string {
	for used[name] {
		name += "_"
	}
	used[name] = true
	return name
}
