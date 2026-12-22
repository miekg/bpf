package rt

import (
	"strings"
	"sync"
	"testing"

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
