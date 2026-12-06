package compiler

import (
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/rlimit"

	"github.com/miekg/bpf/bpf"
	"github.com/miekg/bpf/internal/tests/arith"
	"github.com/miekg/bpf/internal/tests/maps"
	"github.com/miekg/bpf/internal/tests/panics"
	"github.com/miekg/bpf/rt"
)

// load compiles the package in dir and loads it into the kernel, which runs
// the verifier over every program.
func load(t *testing.T, dir string) (*Result, *ebpf.Collection) {
	t.Helper()
	r, err := Compile(dir)
	if err != nil {
		t.Fatal(err)
	}
	if testing.Verbose() {
		for _, p := range r.Progs {
			t.Logf("program %s: %d instructions\n%v", p.Name, len(p.Insns), p.Insns)
		}
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skip("cannot load BPF programs here:", err)
	}
	spec, err := r.CollectionSpec()
	if err != nil {
		t.Fatal(err)
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{LogLevel: ebpf.LogLevelBranch},
	})
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			t.Fatalf("verifier rejected the program:\n%+v", ve)
		}
		if errors.Is(err, ebpf.ErrNotSupported) {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	t.Cleanup(coll.Close)
	return r, coll
}

// TestArith runs the same Go function in the kernel and as plain Go on
// random packets and requires identical results.
func TestArith(t *testing.T) {
	_, coll := load(t, "../internal/tests/arith")
	prog := coll.Programs["Run"]
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 2000; i++ {
		pkt := make([]byte, 64)
		rng.Read(pkt)
		switch i % 5 {
		case 1:
			pkt[16] = byte(rng.Intn(70)) // shift counts around 64
		case 2:
			pkt[1] = 0 // divisor 1
		case 3:
			pkt[2], pkt[3] = 0x12, 0x34
		}
		got, _, err := prog.Test(pkt)
		if err != nil {
			t.Fatal(err)
		}
		want := arith.Run(bpf.NewXDP(pkt))
		if got != want {
			t.Fatalf("packet %x: kernel returned %#x, Go returned %#x", pkt, got, want)
		}
	}
}

// TestMaps feeds the same packets to the kernel program and to the Go
// function, then compares every kernel map with the corresponding Go map.
func TestMaps(t *testing.T) {
	r, coll := load(t, "../internal/tests/maps")
	prog := coll.Programs["Run"]
	data, err := coll.Maps[DataMap].Memory()
	if err != nil {
		t.Fatal(err)
	}
	offset := map[string]int64{}
	for _, g := range r.Globals {
		offset[g.Name] = g.Offset
	}
	limit := rt.NewVar[uint8](data, offset["Limit"])
	if got := limit.Load(); got != 7 {
		t.Fatalf("Limit starts at %d in the kernel, want its initial value 7", got)
	}

	rng := rand.New(rand.NewSource(2))
	for i := 0; i < 500; i++ {
		if i == 250 {
			// Userland changes a variable the kernel reads.
			maps.Limit = 3
			limit.Store(3)
		}
		pkt := make([]byte, 64)
		rng.Read(pkt)
		pkt[0] &= 15 // collide often
		pkt[1] &= 7
		pkt[2] = 0
		// every port is new at first: more events than the channel holds
		got, _, err := prog.Test(pkt)
		if err != nil {
			t.Fatal(err)
		}
		if want := maps.Run(bpf.NewXDP(pkt)); int(got) != want {
			t.Fatalf("result: kernel %d, Go %d", got, want)
		}
	}

	// Package-level variables: kernel memory against the Go variables.
	same(t, "Packets", rt.NewVar[uint64](data, offset["Packets"]).Load(), maps.Packets)
	same(t, "Sum", rt.NewVar[uint32](data, offset["Sum"]).Load(), maps.Sum)
	same(t, "Over", rt.NewVar[int32](data, offset["Over"]).Load(), maps.Over)
	same(t, "Hist", rt.NewVar[[4]uint16](data, offset["Hist"]).Load(), maps.Hist)
	same(t, "Last", rt.NewVar[maps.Flow](data, offset["Last"]).Load(), maps.Last)
	same(t, "Hits", rt.NewVar[struct{ A, B uint32 }](data, offset["Hits"]).Load(), maps.Hits)
	if maps.Packets != 500 || maps.Over == -1000 {
		t.Errorf("variables were not exercised: Packets=%d Over=%d", maps.Packets, maps.Over)
	}

	equal(t, "Counts", rt.NewMap[uint8, uint32](coll.Maps["Counts"]), maps.Counts)
	equal(t, "Totals", rt.NewMap[uint32, maps.Stats](coll.Maps["Totals"]), maps.Totals)
	equal(t, "Seen", rt.NewMap[uint16, bool](coll.Maps["Seen"]), maps.Seen)
	equal(t, "Dropped", rt.NewMap[uint32, uint64](coll.Maps["Dropped"]), maps.Dropped)
	equal(t, "Recent", rt.NewMap[uint8, uint8](coll.Maps["Recent"]), maps.Recent)
	byFlow := map[maps.Flow]maps.Stats{}
	for k, v := range maps.ByFlow {
		byFlow[k] = *v
	}
	equal(t, "ByFlow", rt.NewMap[maps.Flow, maps.Stats](coll.Maps["ByFlow"]), byFlow)

	// The channel: the kernel ring buffer must deliver the events the Go
	// channel holds, in order.
	events, err := rt.NewChan[maps.Event](coll.Maps["Events"])
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	n := len(maps.Events)
	if n == 0 {
		t.Fatal("no events were sent")
	}
	for i := 0; i < n; i++ {
		want := <-maps.Events
		select {
		case got := <-events.C:
			if got != want {
				t.Fatalf("event %d: kernel %+v, Go %+v", i, got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("event %d of %d never arrived from the kernel", i, n)
		}
	}
	t.Logf("%d events, %d dropped by both", n, maps.Dropped[0])
}

func same[T comparable](t *testing.T, name string, kernel, want T) {
	t.Helper()
	if kernel != want {
		t.Errorf("%s: kernel %v, Go %v", name, kernel, want)
	}
}

func equal[K, V comparable](t *testing.T, name string, kernel *rt.Map[K, V], want map[K]V) {
	t.Helper()
	got := map[K]V{}
	for k, v := range kernel.All() {
		got[k] = v
	}
	if len(got) != len(want) {
		t.Errorf("%s: kernel has %d entries, Go has %d", name, len(got), len(want))
	}
	for k, v := range want {
		if g, ok := got[k]; !ok || g != v {
			t.Errorf("%s[%v]: kernel %v (present %v), Go %v", name, k, g, ok, v)
		}
	}
	if len(want) == 0 {
		t.Errorf("%s: test left the map empty", name)
	}
}

// TestUnsupported checks that Go the kernel cannot run is rejected with a
// message that names the construct and where it is.
func TestUnsupported(t *testing.T) {
	_, err := Compile("../internal/tests/bad")
	if err == nil {
		t.Fatal("expected errors")
	}
	t.Logf("\n%v", err)
	for _, want := range []string{
		"bad.go:24:2: goroutines are not supported",
		"bad.go:25:2: defer is not supported",
		"package-level variable counter: strings are not supported",
		"initial value of package-level variable start must be a constant",
		"fmt.Sprint is not available in BPF",
		"key type string",
		"receiving from a channel",
		"floating point is not supported",
		"use a fixed-size array",
		"maps and channels must be package-level variables",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing error %q", want)
		}
	}
}

// TestExamples compiles the examples, loads them (which runs the verifier)
// and checks that the checked-in generated files are current.
func TestExamples(t *testing.T) {
	for _, dir := range []string{"../examples/execsnoop", "../examples/xdpcount"} {
		r, _ := load(t, dir)
		src, err := r.Generate()
		if err != nil {
			t.Fatal(err)
		}
		have, err := os.ReadFile(filepath.Join(dir, GenName))
		if err != nil {
			t.Fatal(err)
		}
		if string(have) != string(src) {
			t.Errorf("%s/%s is stale; run go generate", dir, GenName)
		}
	}
}

// TestKprobe loads a kprobe and kretprobe pair through the verifier.
func TestKprobe(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("the test program reads amd64 registers")
	}
	r, _ := load(t, "../internal/tests/kprobe")
	if len(r.Progs) != 2 {
		t.Fatalf("got %d programs, want 2", len(r.Progs))
	}
}

// TestPanics checks that where Go panics (index out of range, division by
// zero, reading past the packet) the kernel program returns 0.
func TestPanics(t *testing.T) {
	_, coll := load(t, "../internal/tests/panics")
	prog := coll.Programs["Run"]
	native := func(pkt []byte) (res uint32) {
		defer func() {
			if recover() != nil {
				res = 0
			}
		}()
		return panics.Run(bpf.NewXDP(pkt))
	}
	long := func(a, b byte) []byte {
		pkt := make([]byte, 32)
		pkt[0], pkt[1], pkt[20] = a, b, 1
		return pkt
	}
	for _, tc := range []struct {
		name string
		pkt  []byte
		want uint32
	}{
		{"fine", long(1, 4), 33},
		{"index out of range", long(9, 4), 0},
		{"division by zero", long(1, 0), 0},
		{"short packet", long(1, 4)[:14], 0},
	} {
		got, _, err := prog.Test(tc.pkt)
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.want || native(tc.pkt) != tc.want {
			t.Errorf("%s: kernel %d, Go %d, want %d", tc.name, got, native(tc.pkt), tc.want)
		}
	}
}

// TestKernelStructs reads fields of the current task_struct, with offsets
// taken from the running kernel's BTF, and compares them with what the
// operating system reports for this thread.
func TestKernelStructs(t *testing.T) {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		t.Skip("the kernel does not expose its type information")
	}
	r, coll := load(t, "../internal/tests/kernel")
	if len(r.Progs[0].Relos) == 0 {
		t.Fatal("no relocations were recorded")
	}
	data, err := coll.Maps[DataMap].Memory()
	if err != nil {
		t.Fatal(err)
	}
	offset := map[string]int64{}
	for _, g := range r.Globals {
		offset[g.Name] = g.Offset
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// A raw tracepoint program run through BPF_PROG_TEST_RUN executes in
	// the context of the calling thread.
	if _, err := coll.Programs["Run"].Run(&ebpf.RunOptions{Context: make([]byte, 64)}); err != nil {
		t.Fatal(err)
	}

	tid := syscall.Gettid()
	comm, err := os.ReadFile(fmt.Sprintf("/proc/self/task/%d/comm", tid))
	if err != nil {
		t.Fatal(err)
	}
	var wantComm [16]byte
	copy(wantComm[:], strings.TrimSpace(string(comm)))

	same(t, "Runs", rt.NewVar[uint64](data, offset["Runs"]).Load(), 1)
	same(t, "Pid (thread id)", rt.NewVar[int32](data, offset["Pid"]).Load(), int32(tid))
	same(t, "Tgid (process id)", rt.NewVar[int32](data, offset["Tgid"]).Load(), int32(os.Getpid()))
	same(t, "parent process id", rt.NewVar[int32](data, offset["ParentTgid"]).Load(), int32(os.Getppid()))
	same(t, "Comm", rt.NewVar[[16]byte](data, offset["Comm"]).Load(), wantComm)
	same(t, "Comm[0]", rt.NewVar[uint8](data, offset["Initial"]).Load(), wantComm[0])
}

// TestRelocateErrors checks the messages for kernel fields that do not
// exist or have another size on this kernel.
func TestRelocateErrors(t *testing.T) {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		t.Skip("the kernel does not expose its type information")
	}
	insns := asm.Instructions{asm.Add.Imm(asm.R1, 0)}
	for _, tc := range []struct {
		field rt.FieldRef
		want  string
	}{
		{rt.FieldRef{Struct: "task_struct", Member: "no_such_field"}, "has no field no_such_field"},
		{rt.FieldRef{Struct: "task_struct", Member: "pid", Size: 8}, "is 4 bytes on this kernel, but the Go field is 8 bytes"},
		{rt.FieldRef{Struct: "no_such_struct", Member: "x"}, "no struct or union named no_such_struct"},
	} {
		err := rt.Relocate(insns, []rt.Relo{{Insn: 0, Fields: []rt.FieldRef{tc.field}}})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: got error %v, want one containing %q", tc.field, err, tc.want)
		}
	}
	// Fields inside anonymous unions and structs are found as in C.
	insns = asm.Instructions{asm.Add.Imm(asm.R1, 0)}
	err := rt.Relocate(insns, []rt.Relo{{Insn: 0, Fields: []rt.FieldRef{{Struct: "sock_common", Member: "skc_rcv_saddr", Size: 4}}}})
	if err != nil || insns[0].Constant != 4 {
		t.Errorf("sock_common.skc_rcv_saddr: offset %d, error %v; want offset 4", insns[0].Constant, err)
	}
}
