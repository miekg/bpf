package rt

import (
	"testing"

	"github.com/cilium/ebpf"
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
