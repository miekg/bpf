package compiler

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/miekg/bpf/rt"
)

// ELF output
//
// ELF writes the package as the kind of object file clang makes from C: an
// ELF file that libbpf, bpftool, cilium/ebpf, Aya or `ip link` load. It is
// the other way out of the compiler next to Generate, for when the userland
// side is not Go, or not this package.
//
// The generated Go file does at load time, with package rt, what an object
// file has to spell out for a loader that knows nothing of this compiler:
//
//   - A map is a variable in the .maps section whose type, in the type
//     information (BTF), says what kind of map it is.
//   - The package-level variables are the .data section; an instruction
//     that needs their address has a relocation against it.
//   - A field of a kernel struct is a CO-RE relocation: a record that says
//     which instruction holds the offset of which field of a struct that is
//     described, with just the fields the program uses, in the BTF.
//   - A kernel function is an undefined symbol with its type in BTF.
//
// A program goes in a section named for its kind, as libbpf wants it, and
// has one symbol, which covers the program and all its functions: calls
// between them are already relative jumps and need no linker.
//
// kernel, when not nil, is the type information of a kernel and is used to
// get the kind of a field or parameter right where the Go declaration cannot
// tell: an enum is a uint32 in Go. Which kernel does not matter much; the
// loader matches everything by name against the one it loads into.
func (r *Result) ELF(kernel *btf.Spec) ([]byte, error) {
	w := &elfWriter{r: r, kernel: kernel, strs: map[string]uint32{}, structs: map[string]*coreStruct{}, externs: map[string]*elfSym{}}
	b, err := btf.NewBuilder(nil, &btf.BuilderOptions{Deduplicate: true})
	if err != nil {
		return nil, err
	}
	w.b = b

	// Sections 1 and up; 0 is the empty one every ELF file starts with.
	w.sections = []*elfSection{{}}
	if err := w.core(); err != nil {
		return nil, err
	}
	if len(r.DataInit) > 0 {
		if err := w.data(); err != nil {
			return nil, err
		}
	}
	if len(r.RoData) > 0 {
		// What cannot change: loaders make a frozen map of this section.
		w.rodataSec = w.add(&elfSection{name: RoDataMap, typ: shtProgbits, flags: shfAlloc, data: r.RoData, align: 8})
	}
	if err := w.maps(); err != nil {
		return nil, err
	}
	if err := w.programs(); err != nil {
		return nil, err
	}
	if len(w.ksyms) > 0 {
		if _, err := b.Add(&btf.Datasec{Name: ".ksyms", Vars: w.ksyms}); err != nil {
			return nil, err
		}
	}
	w.add(&elfSection{name: "license", typ: shtProgbits, flags: shfAlloc | shfWrite, data: append([]byte(r.License), 0), align: 1})
	if err := w.btf(); err != nil {
		return nil, err
	}
	return w.bytes(), nil
}

// ELF constants. debug/elf has them, but as typed values that need
// converting at every use.
const (
	shtProgbits = 1
	shtSymtab   = 2
	shtStrtab   = 3
	shtRel      = 9

	shfWrite    = 1
	shfAlloc    = 2
	shfExec     = 4
	shfInfoLink = 0x40

	sttObject  = 1
	sttFunc    = 2
	sttSection = 3
	stbGlobal  = 1 << 4

	relo64    = 1  // R_BPF_64_64: the address in a 16-byte load
	reloAbs64 = 2  // R_BPF_64_ABS64: an address in data
	relo32    = 10 // R_BPF_64_32: a call
)

type elfSection struct {
	name    string
	typ     uint32
	flags   uint64
	data    []byte
	link    func() uint32
	info    func() uint32
	align   uint64
	entsize uint64
	index   int
	rels    []elfRel
	sym     *elfSym // its section symbol, if anything refers to it
}

type elfSym struct {
	name  string
	info  byte
	sec   *elfSection // nil: undefined
	value uint64
	size  uint64
	index uint32
}

type elfRel struct {
	off uint64
	sym *elfSym
	typ uint32
}

type elfWriter struct {
	r        *Result
	kernel   *btf.Spec
	b        *btf.Builder
	sections []*elfSection
	syms     []*elfSym

	strs  map[string]uint32 // strings added to the BTF string table
	extra []byte

	dataSec   *elfSection
	rodataSec *elfSection
	mapSyms   map[string]*elfSym
	externs   map[string]*elfSym
	ksyms     []btf.VarSecinfo

	structs map[string]*coreStruct

	funcInfo, lineInfo, coreRelo []extSection
}

// extSection is the part of one table of .BTF.ext that is about one section.
type extSection struct {
	sec  string
	recs [][]uint32
}

func (w *elfWriter) add(s *elfSection) *elfSection {
	s.index = len(w.sections)
	w.sections = append(w.sections, s)
	return s
}

func (w *elfWriter) symbol(s *elfSym) *elfSym {
	w.syms = append(w.syms, s)
	return s
}

// secSym returns the symbol that stands for a section itself.
func (w *elfWriter) secSym(s *elfSection) *elfSym {
	if s.sym == nil {
		s.sym = w.symbol(&elfSym{info: sttSection, sec: s})
	}
	return s.sym
}

// sectionName is the name libbpf knows a program of this kind by.
func sectionName(p *Program) (string, error) {
	s := ""
	if p.Sleepable {
		s = ".s"
	}
	switch p.Kind {
	case "xdp", "tc", "sockops", "sk_msg", "sk_lookup", "perf_event":
		return p.Kind, nil
	case "socket_filter":
		return "socket", nil
	case "cgroup_skb":
		return "cgroup_skb/" + p.Attach, nil
	case "cgroup_sock_addr":
		return "cgroup/" + p.Attach, nil
	case "tracepoint", "kprobe", "kretprobe":
		return p.Kind + "/" + p.Attach, nil
	case "raw_tracepoint":
		return "raw_tp/" + p.Attach, nil
	case "tp_btf", "fentry", "fexit", "lsm", "iter":
		return p.Kind + s + "/" + p.Attach, nil
	case "uprobe", "uretprobe":
		// libbpf can attach by itself when it is told the executable.
		if path, sym, ok := strings.Cut(p.Attach, ":"); ok && strings.HasPrefix(path, "/") {
			return p.Kind + s + "/" + path + ":" + sym, nil
		}
		return p.Kind + s, nil
	}
	return "", fmt.Errorf("%s: no section name for a %s program", p.Name, p.Kind)
}

// data writes the package-level variables as the .data section.
func (w *elfWriter) data() error {
	r := w.r
	w.dataSec = w.add(&elfSection{name: ".data", typ: shtProgbits, flags: shfAlloc | shfWrite, data: r.DataInit, align: 8})
	ds := &btf.Datasec{Name: ".data", Size: uint32(len(r.DataInit))}
	for _, g := range r.Globals {
		t, ok := btfOf(r.pkg.TypesSizes, g.Type)
		if !ok || g.Size == 0 || g.Lib != "" {
			continue // still there, only not described
		}
		w.symbol(&elfSym{name: g.Name, info: stbGlobal | sttObject, sec: w.dataSec, value: uint64(g.Offset), size: uint64(g.Size)})
		ds.Vars = append(ds.Vars, btf.VarSecinfo{
			Type:   &btf.Var{Name: btfIdent(g.Name), Type: t, Linkage: btf.GlobalVar},
			Offset: uint32(g.Offset),
			Size:   uint32(g.Size),
		})
	}
	sort.Slice(ds.Vars, func(i, j int) bool { return ds.Vars[i].Offset < ds.Vars[j].Offset })
	if len(ds.Vars) == 0 {
		return nil
	}
	_, err := w.b.Add(ds)
	return err
}

func btfIdent(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return r
		}
		return '_'
	}, s)
}

var (
	btfInt   = &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	btfIndex = &btf.Int{Name: "__ARRAY_SIZE_TYPE__", Size: 4}
)

// num is how a number is written in the definition of a map: as the length
// of an array that a pointer points to.
func num(n uint32) btf.Type {
	return &btf.Pointer{Target: &btf.Array{Type: btfInt, Index: btfIndex, Nelems: n}}
}

// mapDef describes a map the way libbpf's __uint and __type macros do. It
// also returns the size the definition takes in .maps.
func (w *elfWriter) mapDef(m *Map) (*btf.Struct, uint32) {
	st := &btf.Struct{}
	field := func(name string, t btf.Type) {
		st.Members = append(st.Members, btf.Member{Name: name, Type: t, Offset: btf.Bits(8 * st.Size)})
		st.Size += 8
	}
	field("type", num(uint32(m.Type)))
	if m.MaxEntries > 0 {
		field("max_entries", num(m.MaxEntries))
	}
	typed := false
	switch m.Type {
	case ebpf.Hash, ebpf.LRUHash, ebpf.PerCPUHash, ebpf.LRUCPUHash, ebpf.Array, ebpf.PerCPUArray:
		typed = m.Key != nil && m.Value != nil
	}
	sizes := w.r.pkg.TypesSizes
	var key, value btf.Type
	if typed {
		k, ok1 := btfOf(sizes, m.Key)
		v, ok2 := btfOf(sizes, m.Value)
		if typed = ok1 && ok2; typed {
			key, value = k, v
		}
	}
	if m.Object != "" {
		// The kernel insists on the types of a per-object map.
		if v, ok := btfOf(sizes, m.Value); ok {
			key, value, typed = &btf.Int{Name: "int32", Size: 4, Encoding: btf.Signed}, v, true
		}
	}
	switch {
	case m.Type == ebpf.RingBuf:
	case typed:
		field("key", &btf.Pointer{Target: key})
		field("value", &btf.Pointer{Target: value})
	default:
		if m.KeySize > 0 {
			field("key_size", num(m.KeySize))
		}
		if m.ValueSize > 0 {
			field("value_size", num(m.ValueSize))
		}
	}
	if m.Flags != 0 {
		field("map_flags", num(m.Flags))
	}
	size := st.Size
	switch {
	case m.Inner != nil:
		in, _ := w.mapDef(m.Inner)
		in.Name = ""
		st.Members = append(st.Members, btf.Member{Name: "values", Offset: btf.Bits(8 * st.Size),
			Type: &btf.Array{Type: &btf.Pointer{Target: in}, Index: btfIndex}})
	case len(m.Progs) > 0:
		proto := &btf.FuncProto{Return: btfInt, Params: []btf.FuncParam{{Name: "ctx", Type: &btf.Pointer{Target: &btf.Void{}}}}}
		st.Members = append(st.Members, btf.Member{Name: "values", Offset: btf.Bits(8 * st.Size),
			Type: &btf.Array{Type: &btf.Pointer{Target: proto}, Index: btfIndex}})
		slots := uint32(0)
		for slot := range m.Progs {
			slots = max(slots, slot+1)
		}
		size += 8 * slots
	}
	return st, size
}

// maps writes the .maps section.
func (w *elfWriter) maps() error {
	w.mapSyms = map[string]*elfSym{}
	if len(w.r.Maps) == 0 {
		return nil
	}
	sec := w.add(&elfSection{name: ".maps", typ: shtProgbits, flags: shfAlloc | shfWrite, align: 8})
	ds := &btf.Datasec{Name: ".maps"}
	for _, m := range w.r.Maps {
		def, size := w.mapDef(m)
		off := uint32(len(sec.data))
		sec.data = append(sec.data, make([]byte, size)...)
		w.mapSyms[m.Name] = w.symbol(&elfSym{name: m.Name, info: stbGlobal | sttObject, sec: sec, value: uint64(off), size: uint64(size)})
		ds.Vars = append(ds.Vars, btf.VarSecinfo{
			Type:   &btf.Var{Name: btfIdent(m.Name), Type: def, Linkage: btf.GlobalVar},
			Offset: off,
			Size:   size,
		})
	}
	ds.Size = uint32(len(sec.data))
	_, err := w.b.Add(ds)
	return err
}

// progSlots writes the relocations that put programs in the slots of the
// arrays of programs. It runs once the programs have their symbols.
func (w *elfWriter) progSlots(progs map[string]*elfSym) {
	for _, m := range w.r.Maps {
		if len(m.Progs) == 0 {
			continue
		}
		def, _ := w.mapDef(m)
		sym := w.mapSyms[m.Name]
		for slot := range m.MaxEntries {
			if name, ok := m.Progs[slot]; ok && progs[name] != nil {
				sym.sec.rels = append(sym.sec.rels, elfRel{off: sym.value + uint64(def.Size) + 8*uint64(slot), sym: progs[name], typ: reloAbs64})
			}
		}
	}
}

// programs writes the programs with their relocations and what .BTF.ext
// says about them. The function of a program goes in the section named for
// its kind; the functions it calls go in .text, each with a symbol, and a
// call is a relocation against that symbol. That is how libbpf wants it: it
// puts a program and what it calls together again when it loads.
//
// The compiler compiles a function once for every program that uses it, so
// .text can have several functions of one name. Their symbols are told
// apart by the name of the program.
func (w *elfWriter) programs() error {
	bySec := map[string]*elfSection{}
	progSyms := map[string]*elfSym{}
	used := map[string]bool{}
	for _, p := range w.r.Progs {
		used[p.Name] = true
	}
	section := func(name string) *elfSection {
		if bySec[name] == nil {
			bySec[name] = w.add(&elfSection{name: name, typ: shtProgbits, flags: shfAlloc | shfExec, align: 8})
		}
		return bySec[name]
	}
	ext := func(list *[]extSection, sec string) *extSection {
		for i := range *list {
			if (*list)[i].sec == sec {
				return &(*list)[i]
			}
		}
		*list = append(*list, extSection{sec: sec})
		return &(*list)[len(*list)-1]
	}
	le := binary.LittleEndian
	for _, p := range w.r.Progs {
		name, err := sectionName(p)
		if err != nil {
			return err
		}
		insns := make(asm.Instructions, len(p.Insns))
		copy(insns, p.Insns)
		rt.Annotate(insns, nil, p.Funcs)
		var buf bytes.Buffer
		if err := insns.Marshal(&buf, le); err != nil {
			return fmt.Errorf("%s: %w", p.Name, err)
		}
		code := buf.Bytes()
		// Where each instruction is: a 64-bit load takes two places.
		at := make([]uint32, len(insns)+1)
		for i, ins := range insns {
			at[i+1] = at[i] + 8
			if ins.OpCode.IsDWordLoad() {
				at[i+1] += 8
			}
		}
		put32 := func(off uint32, v uint32) { le.PutUint32(code[off:], v) }

		// The functions: where each starts in code, and where it goes.
		type fn struct {
			from, to uint32 // in code
			sec      *elfSection
			base     uint32 // of from, in sec
			sym      *elfSym
		}
		if len(p.Funcs) == 0 || p.Funcs[0].Insn != 0 {
			return fmt.Errorf("%s: internal error: the program does not start with its function", p.Name)
		}
		fns := make([]*fn, len(p.Funcs))
		starts := map[uint32]*fn{}
		for k, f := range p.Funcs {
			fns[k] = &fn{from: at[f.Insn], to: uint32(len(code))}
			if k > 0 {
				fns[k-1].to = fns[k].from
			}
			starts[fns[k].from] = fns[k]
		}
		for k, f := range fns {
			info := byte(sttFunc)
			symName := p.Name
			f.sec = section(name)
			if k > 0 {
				f.sec = section(".text")
				symName = btfIdent(p.Funcs[k].Name)
				if used[symName] {
					symName = p.Name + "." + symName
				}
			}
			used[symName] = true
			if k == 0 || p.Funcs[k].Global {
				info |= stbGlobal
			}
			f.base = uint32(len(f.sec.data))
			f.sec.data = append(f.sec.data, make([]byte, f.to-f.from)...) // filled in below
			f.sym = w.symbol(&elfSym{name: symName, info: info, sec: f.sec, value: uint64(f.base), size: uint64(f.to - f.from)})
		}
		progSyms[p.Name] = fns[0].sym
		// where says in which function the instruction at o in code is,
		// and at which offset of its section.
		k := 0
		where := func(o uint32) (*fn, uint32) {
			for k+1 < len(fns) && o >= fns[k+1].from {
				k++
			}
			for k > 0 && o < fns[k].from {
				k--
			}
			return fns[k], fns[k].base + o - fns[k].from
		}

		for i, ins := range insns {
			o := at[i]
			f, so := where(o)
			if fm := btf.FuncMetadata(&insns[i]); fm != nil {
				if i == 0 {
					fm.Linkage = btf.GlobalFunc // as its symbol is
				}
				id, err := w.b.Add(fm)
				if err != nil {
					return fmt.Errorf("%s: %w", p.Name, err)
				}
				e := ext(&w.funcInfo, f.sec.name)
				e.recs = append(e.recs, []uint32{so, uint32(id)})
			}
			src := code[o+1] >> 4
			switch {
			case code[o] == 0x85 && src == 1, code[o] == 0x18 && src == 4:
				// A call of a function of the program, or the address
				// of one: the linker's business.
				target := starts[uint32(int64(o)+8*(int64(int32(le.Uint32(code[o+4:])))+1))]
				if target == nil {
					return fmt.Errorf("%s: internal error: instruction %d refers to something that is not a function", p.Name, i)
				}
				switch {
				case code[o] == 0x85 && target.sym.info&stbGlobal != 0:
					put32(o+4, 0xffffffff)
					f.sec.rels = append(f.sec.rels, elfRel{off: uint64(so), sym: target.sym, typ: relo32})
				case code[o] == 0x85:
					// A function that is not global is named as
					// clang does: by where it is in .text, counted
					// in instructions, and less one, as a call
					// counts from the instruction behind it.
					put32(o+4, target.base/8-1)
					f.sec.rels = append(f.sec.rels, elfRel{off: uint64(so), sym: w.secSym(target.sec), typ: relo32})
				default:
					// The address of a function: its offset in .text.
					put32(o+4, target.base)
					f.sec.rels = append(f.sec.rels, elfRel{off: uint64(so), sym: w.secSym(target.sec), typ: relo64})
				}
			case ins.IsLoadFromMap() && ins.Reference() != "":
				// The loader fills in the address.
				code[o+1] &= 0x0f
				put32(o+12, 0)
				if ins.Reference() == DataMap {
					put32(o+4, uint32(uint64(ins.Constant)>>32))
					f.sec.rels = append(f.sec.rels, elfRel{off: uint64(so), sym: w.secSym(w.dataSec), typ: relo64})
					continue
				}
				if ins.Reference() == RoDataMap {
					put32(o+4, uint32(uint64(ins.Constant)>>32))
					f.sec.rels = append(f.sec.rels, elfRel{off: uint64(so), sym: w.secSym(w.rodataSec), typ: relo64})
					continue
				}
				sym := w.mapSyms[ins.Reference()]
				if sym == nil {
					return fmt.Errorf("%s: instruction %d refers to a map %s that does not exist", p.Name, i, ins.Reference())
				}
				put32(o+4, 0)
				f.sec.rels = append(f.sec.rels, elfRel{off: uint64(so), sym: sym, typ: relo64})
			}
		}

		for _, rl := range p.Relos {
			o := at[rl.Insn]
			f, so := where(o)
			if rl.Kfunc != "" {
				sym, err := w.extern(rl.Kfunc)
				if err != nil {
					return fmt.Errorf("%s: %w", p.Name, err)
				}
				code[o+1] = code[o+1]&0x0f | 1<<4 // BPF_PSEUDO_CALL, as clang has it
				put32(o+4, 0xffffffff)
				f.sec.rels = append(f.sec.rels, elfRel{off: uint64(so), sym: sym, typ: relo32})
				continue
			}
			var extra int64
			if rl.Offset {
				extra = int64(int16(le.Uint16(code[o+2:])))
			} else {
				extra = int64(int32(le.Uint32(code[o+4:])))
			}
			id, access, local, err := w.access(rl.Fields, extra)
			if err != nil {
				return fmt.Errorf("%s: %w", p.Name, err)
			}
			if rl.Offset {
				if local > 0x7fff {
					return fmt.Errorf("%s: too many fields of %s are used for one object file", p.Name, rl.Fields[0].Struct)
				}
				le.PutUint16(code[o+2:], uint16(local))
			} else {
				put32(o+4, local)
			}
			e := ext(&w.coreRelo, f.sec.name)
			e.recs = append(e.recs, []uint32{so, uint32(id), w.str(access), 0 /* the byte offset of a field */})
		}

		for _, l := range p.Lines {
			if l.Insn < 0 || l.Insn >= len(insns) || l.File == "" {
				continue
			}
			f, so := where(at[l.Insn])
			e := ext(&w.lineInfo, f.sec.name)
			e.recs = append(e.recs, []uint32{so, w.str(l.File), w.str(l.Text), uint32(l.Line)<<10 | 1})
		}
		for _, f := range fns {
			copy(f.sec.data[f.base:], code[f.from:f.to])
		}
	}
	// The loaders want the records of a section in the order of the code.
	for _, t := range []*[]extSection{&w.funcInfo, &w.lineInfo, &w.coreRelo} {
		for _, e := range *t {
			sort.SliceStable(e.recs, func(i, j int) bool { return e.recs[i][0] < e.recs[j][0] })
		}
	}
	w.progSlots(progSyms)
	return nil
}

// str returns the place of s in the BTF string table, which the tables of
// .BTF.ext point into. The builder only puts the names of types there, so
// these are added behind them afterwards.
func (w *elfWriter) str(s string) uint32 {
	if off, ok := w.strs[s]; ok {
		return off
	}
	off := uint32(len(w.extra))
	w.extra = append(append(w.extra, s...), 0)
	w.strs[s] = off
	return off
}

// btf writes .BTF and .BTF.ext.
func (w *elfWriter) btf() error {
	// The section names the tables are keyed by are strings as well.
	tables := []*[]extSection{&w.funcInfo, &w.lineInfo, &w.coreRelo}
	for _, t := range tables {
		for _, e := range *t {
			w.str(e.sec)
		}
	}
	blob, err := w.b.Marshal(nil, &btf.MarshalOptions{Order: binary.LittleEndian})
	if err != nil {
		return fmt.Errorf("type information: %w", err)
	}
	// The header: magic, version, flags, its length, then offset and length
	// of the types and of the strings. The strings come last.
	le := binary.LittleEndian
	hdr, strOff, strLen := le.Uint32(blob[4:]), le.Uint32(blob[16:]), le.Uint32(blob[20:])
	if int(hdr+strOff+strLen) != len(blob) {
		return fmt.Errorf("type information: the strings are not at the end")
	}
	le.PutUint32(blob[20:], strLen+uint32(len(w.extra)))
	blob = append(blob, w.extra...)
	w.add(&elfSection{name: ".BTF", typ: shtProgbits, data: blob, align: 4})

	var body []byte
	var spans [3][2]uint32
	u32 := func(v uint32) { body = le.AppendUint32(body, v) }
	for i, t := range tables {
		spans[i][0] = uint32(len(body))
		if len(*t) > 0 && (i < 2 || len(w.coreRelo) > 0) {
			u32(uint32(4 * len((*t)[0].recs[0]))) // the size of a record
			for _, e := range *t {
				u32(strLen + w.strs[e.sec])
				u32(uint32(len(e.recs)))
				for _, rec := range e.recs {
					for j, v := range rec {
						// Columns that are strings: the file and
						// the text of a line, the path of a field.
						if i == 1 && (j == 1 || j == 2) || i == 2 && j == 2 {
							v += strLen
						}
						u32(v)
					}
				}
			}
		}
		spans[i][1] = uint32(len(body)) - spans[i][0]
	}
	ext := []byte{0x9f, 0xeb, 1, 0}
	ext = le.AppendUint32(ext, 32)
	for _, s := range spans {
		ext = le.AppendUint32(le.AppendUint32(ext, s[0]), s[1])
	}
	w.add(&elfSection{name: ".BTF.ext", typ: shtProgbits, data: append(ext, body...), align: 4})
	return nil
}

// bytes lays the file out: the header, the sections, the section table.
func (w *elfWriter) bytes() []byte {
	// Relocations get sections of their own, and symbols a table, with
	// the local ones first.
	symtab := &elfSection{name: ".symtab", typ: shtSymtab, align: 8, entsize: 24}
	strtab := &elfSection{name: ".strtab", typ: shtStrtab, align: 1, data: []byte{0}}
	name := func(s string) uint32 {
		if s == "" {
			return 0
		}
		off := uint32(len(strtab.data))
		strtab.data = append(append(strtab.data, s...), 0)
		return off
	}
	sort.SliceStable(w.syms, func(i, j int) bool { return w.syms[i].info&stbGlobal < w.syms[j].info&stbGlobal })
	le := binary.LittleEndian
	symtab.data = make([]byte, 24) // the undefined symbol
	locals := uint32(1)
	for i, s := range w.syms {
		s.index = uint32(i + 1)
		if s.info&stbGlobal == 0 {
			locals = s.index + 1
		}
		shndx := uint16(0)
		if s.sec != nil {
			shndx = uint16(s.sec.index)
		}
		symtab.data = le.AppendUint32(symtab.data, name(s.name))
		symtab.data = append(symtab.data, s.info, 0)
		symtab.data = le.AppendUint16(symtab.data, shndx)
		symtab.data = le.AppendUint64(symtab.data, s.value)
		symtab.data = le.AppendUint64(symtab.data, s.size)
	}
	for _, s := range w.sections[1:] {
		if len(s.rels) == 0 {
			continue
		}
		target := s
		rel := &elfSection{name: ".rel" + s.name, typ: shtRel, flags: shfInfoLink, align: 8, entsize: 16,
			link: func() uint32 { return uint32(symtab.index) }, info: func() uint32 { return uint32(target.index) }}
		sort.SliceStable(s.rels, func(i, j int) bool { return s.rels[i].off < s.rels[j].off })
		for _, r := range s.rels {
			rel.data = le.AppendUint64(rel.data, r.off)
			rel.data = le.AppendUint64(rel.data, uint64(r.sym.index)<<32|uint64(r.typ))
		}
		w.add(rel)
	}
	w.add(symtab)
	w.add(strtab)
	symtab.link = func() uint32 { return uint32(strtab.index) }
	symtab.info = func() uint32 { return locals }

	out := make([]byte, 64)
	type placed struct{ name, off uint32 }
	where := make([]placed, len(w.sections))
	for i, s := range w.sections[1:] {
		where[i+1].name = name(s.name)
	}
	for i, s := range w.sections[1:] {
		for uint64(len(out))%max(s.align, 1) != 0 {
			out = append(out, 0)
		}
		where[i+1].off = uint32(len(out))
		out = append(out, s.data...)
	}
	for len(out)%8 != 0 {
		out = append(out, 0)
	}
	shoff := uint64(len(out))
	for i, s := range w.sections {
		var link, info uint32
		if s.link != nil {
			link = s.link()
		}
		if s.info != nil {
			info = s.info()
		}
		out = le.AppendUint32(out, where[i].name)
		out = le.AppendUint32(out, s.typ)
		out = le.AppendUint64(out, s.flags)
		out = le.AppendUint64(out, 0) // address
		out = le.AppendUint64(out, uint64(where[i].off))
		out = le.AppendUint64(out, uint64(len(s.data)))
		out = le.AppendUint32(out, link)
		out = le.AppendUint32(out, info)
		out = le.AppendUint64(out, s.align)
		out = le.AppendUint64(out, s.entsize)
	}
	copy(out, []byte{0x7f, 'E', 'L', 'F', 2 /* 64-bit */, 1 /* little-endian */, 1})
	le.PutUint16(out[16:], 1)   // a relocatable file
	le.PutUint16(out[18:], 247) // for the BPF machine
	le.PutUint32(out[20:], 1)
	le.PutUint64(out[40:], shoff)
	le.PutUint16(out[52:], 64) // the size of this header
	le.PutUint16(out[58:], 64) // and of a section header
	le.PutUint16(out[60:], uint16(len(w.sections)))
	le.PutUint16(out[62:], uint16(strtab.index))
	return out
}
