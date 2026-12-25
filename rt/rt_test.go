package rt

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/rlimit"
)

type flow struct {
	Proto uint8
	Port  uint16
	Addr  [4]uint8
}

type stats struct {
	Packets uint64
	Seen    bool
	Hist    [3]int32
}

// TestMapBTF creates a map whose key and value carry BTF built from Go
// types. The kernel checks that description against the map's sizes.
func TestMapBTF(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skip(err)
	}
	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Name: "btf_test", Type: ebpf.Hash, KeySize: 8, ValueSize: 24, MaxEntries: 4,
		Key: BTFOf[flow](), Value: BTFOf[stats](),
	})
	if err != nil {
		t.Skip("cannot create maps here:", err)
	}
	defer m.Close()
	info, err := m.Info()
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := info.BTFID(); !ok || id == 0 {
		t.Fatalf("the kernel map has no BTF attached (id %d, known %v)", id, ok)
	}

	typed := NewMap[flow, stats](m)
	k := flow{Proto: 6, Port: 443, Addr: [4]uint8{10, 0, 0, 1}}
	want := stats{Packets: 9, Seen: true, Hist: [3]int32{-1, 2, -3}}
	if err := typed.Put(k, want); err != nil {
		t.Fatal(err)
	}
	if got, ok := typed.Get(k); !ok || got != want {
		t.Fatalf("got %+v (found %v), want %+v", got, ok, want)
	}
	if BTFOf[struct{ P *int }]() != nil {
		t.Error("a struct with a pointer should have no BTF")
	}
}

// TestMutexBTF checks that a sync.Mutex is described as the kernel's lock.
func TestMutexBTF(t *testing.T) {
	type locked struct {
		N  uint32
		mu sync.Mutex
		M  uint64
	}
	st, ok := BTFOf[locked]().(*btf.Struct)
	if !ok || len(st.Members) != 3 || st.Size != 24 {
		t.Fatalf("got %v", BTFOf[locked]())
	}
	lock, ok := st.Members[1].Type.(*btf.Struct)
	if !ok || lock.Name != "bpf_spin_lock" || lock.Size != 4 || st.Members[1].Offset != 32 || st.Members[2].Offset != 128 {
		t.Errorf("the mutex is described as %v at bit %d, and what follows is at bit %d", st.Members[1].Type, st.Members[1].Offset, st.Members[2].Offset)
	}
}

// TestDataMapBTF creates the map that holds package-level variables with a
// description of them, and checks that the kernel takes it.
func TestDataMapBTF(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skip(err)
	}
	init := make([]byte, 64)
	init[8] = 7
	spec := DataMapSpec("pkgdata", init,
		DataVar{Name: "counter", Offset: 0, Type: BTFOf[uint64]()},
		DataVar{Name: "limit", Offset: 8, Type: BTFOf[uint32]()},
		DataVar{Name: "skipped", Offset: 12, Type: nil},
		DataVar{Name: "totals", Offset: 16, Type: BTFOf[stats]()},
		DataVar{Name: "too far", Offset: 60, Type: BTFOf[uint64]()},
	)
	st, ok := spec.Value.(*btf.Struct)
	if !ok || len(st.Members) != 3 || st.Members[2].Name != "totals" || st.Members[2].Offset.Bytes() != 16 {
		t.Fatalf("value type %+v", spec.Value)
	}
	m, err := ebpf.NewMap(spec)
	if err != nil {
		t.Skip("cannot create maps here:", err)
	}
	defer m.Close()
	info, err := m.Info()
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := info.BTFID(); !ok || id == 0 {
		t.Fatalf("the data map has no BTF attached (id %d, known %v)", id, ok)
	}
	var value [64]byte
	if err := m.Lookup(uint32(0), &value); err != nil || value[8] != 7 {
		t.Fatalf("initial contents: %v, %v", value[:16], err)
	}
	if plain := DataMapSpec("pkgdata", init); plain.Value != nil {
		t.Error("a data map without variables should have no BTF")
	}
}

// TestKfuncRelocation checks that a call to a kernel function gets the
// function's BTF id, and that a function the kernel lacks is reported.
func TestKfuncRelocation(t *testing.T) {
	if _, err := btf.LoadKernelSpec(); err != nil {
		t.Skip("no kernel BTF:", err)
	}
	insns := asm.Instructions{{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call), Src: asm.PseudoKfuncCall}}
	if err := Relocate(insns, []Relo{{Insn: 0, Kfunc: "bpf_rcu_read_lock"}}); err != nil {
		t.Skip("this kernel has no bpf_rcu_read_lock:", err)
	}
	if insns[0].Constant <= 0 || !insns[0].IsKfuncCall() {
		t.Errorf("call instruction after relocation: %v", insns[0])
	}
	err := Relocate(insns, []Relo{{Insn: 0, Kfunc: "bpf_no_such_function"}})
	if err == nil || !strings.Contains(err.Error(), "no function bpf_no_such_function") {
		t.Errorf("a missing kernel function: %v", err)
	}
}

// TestAddrs turns values with netip.Addrs in them into what the kernel has
// and back.
func TestAddrs(t *testing.T) {
	type key struct {
		Src, Dst netip.Addr
		Port     uint16
		Nets     [2]netip.Prefix
	}
	k := key{
		Src:  netip.MustParseAddr("192.0.2.7"),
		Dst:  netip.MustParseAddr("2001:db8::1"),
		Port: 53,
		Nets: [2]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), {}},
	}
	b := out(&k)
	if len(b) != int(unsafe.Sizeof(k)) {
		t.Fatalf("%d bytes for a value of %d", len(b), unsafe.Sizeof(k))
	}
	word := func(off uintptr) uint64 { return binary.NativeEndian.Uint64(b[off:]) }
	if hi, lo, fam := word(0), word(8), word(16); hi != 0 || lo != 0xffff_c000_0207 || fam != kernelV4 {
		t.Errorf("192.0.2.7 is %x %x %d for the kernel", hi, lo, fam)
	}
	if hi, lo, fam := word(24), word(32), word(40); hi != 0x20010db8_00000000 || lo != 1 || fam != kernelV6 {
		t.Errorf("2001:db8::1 is %x %x %d for the kernel", hi, lo, fam)
	}
	if fam := word(unsafe.Offsetof(k.Nets) + 32 + 16); fam != 0 {
		t.Errorf("the Addr that is none is %d for the kernel", fam)
	}
	var back key
	buf, done := in(&back)
	copy(buf, b)
	done()
	if back != k {
		t.Errorf("back from the kernel: %+v, want %+v", back, k)
	}
	if got := back.Dst.String(); got != "2001:db8::1" {
		t.Errorf("an address from the kernel prints as %q", got)
	}
	// A record that is shorter than the value: the rest is zero.
	var short key
	fromKernel(b[:30], &short, addrsOf[key]())
	if short != (key{Src: k.Src}) {
		t.Errorf("from a short record: %+v", short)
	}
	// A value without addresses is its own memory.
	n := uint32(7)
	if buf, _ := in(&n); &buf[0] != (*byte)(unsafe.Pointer(&n)) || &out(&n)[0] != &buf[0] {
		t.Error("a plain value is copied")
	}
}
