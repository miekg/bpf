package compiler

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	maps0 "maps"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/tools/go/packages"

	"github.com/miekg/bpf/bpf"
	"github.com/miekg/bpf/internal/tests/arith"
	"github.com/miekg/bpf/internal/tests/deferred"
	"github.com/miekg/bpf/internal/tests/lang"
	"github.com/miekg/bpf/internal/tests/maps"
	"github.com/miekg/bpf/internal/tests/maptypes"
	"github.com/miekg/bpf/internal/tests/panics"
	"github.com/miekg/bpf/internal/tests/resize"
	"github.com/miekg/bpf/internal/tests/skb"
	"github.com/miekg/bpf/internal/tests/slices"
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
		if ve, ok := errors.AsType[*ebpf.VerifierError](err); ok {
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
	for i := range 2000 {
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

// TestLang does the same for a collection of language features.
func TestLang(t *testing.T) {
	_, coll := load(t, "../internal/tests/lang")
	prog := coll.Programs["Run"]
	rng := rand.New(rand.NewSource(3))
	for range 2000 {
		pkt := make([]byte, 64)
		rng.Read(pkt)
		got, _, err := prog.Test(pkt)
		if err != nil {
			t.Fatal(err)
		}
		want := lang.Run(bpf.NewXDP(append([]byte(nil), pkt...)))
		if got != want {
			t.Fatalf("packet %x: kernel returned %#x, Go returned %#x", pkt, got, want)
		}
	}
}

// TestResize runs a program that pushes, pops, trims and grows the packet,
// and compares the result and the outgoing packet with plain Go.
// TestDefer compares deferred calls in the kernel with plain Go: the result,
// and which calls ran in which order, also when the program panics.
func TestDefer(t *testing.T) {
	r, coll := load(t, "../internal/tests/deferred")
	data, err := coll.Maps[DataMap].Memory()
	if err != nil {
		t.Fatal(err)
	}
	var order *rt.Var[uint64]
	for _, g := range r.Globals {
		if g.Name == "Order" {
			order = rt.NewVar[uint64](data, g.Offset)
		}
	}
	rng := rand.New(rand.NewSource(6))
	panics, orders := 0, map[uint64]bool{}
	for range 3000 {
		pkt := make([]byte, 64)
		rng.Read(pkt)
		got, _, err := coll.Programs["Run"].Test(pkt)
		if err != nil {
			t.Fatal(err)
		}
		want := func() (ret uint32) {
			defer func() {
				if recover() != nil {
					ret = 0
				}
			}()
			return deferred.Run(bpf.NewXDP(pkt))
		}()
		if got != want || order.Load() != deferred.Order {
			t.Fatalf("packet %x:\nkernel returned %#x after deferred calls %x\nGo     returned %#x after deferred calls %x", pkt, got, order.Load(), want, deferred.Order)
		}
		if want == 0 {
			panics++
		}
		orders[deferred.Order] = true
	}
	if panics < 300 || panics > 2700 || len(orders) < 100 {
		t.Errorf("%d panics and %d different orders in 3000 runs", panics, len(orders))
	}
}

// TestKfuncs calls functions of the kernel from an XDP program.
func TestKfuncs(t *testing.T) {
	_, coll := load(t, "../internal/tests/kfunc")

	// The task behind a process id, and a field of it read directly.
	pkt := make([]byte, 64)
	binary.LittleEndian.PutUint32(pkt, uint32(os.Getpid()))
	got, _, err := coll.Programs["Task"].Test(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if int(got) != os.Getpid() {
		t.Errorf("thread group of this process: kernel says %d, want %d", got, os.Getpid())
	}
	binary.LittleEndian.PutUint32(pkt, 0x7ffffff0)
	if got, _, _ := coll.Programs["Task"].Test(pkt); got != 0 {
		t.Errorf("a process that does not exist: got %d, want 0", got)
	}

	// The same with the release deferred, and something that can panic
	// while the task is held.
	binary.LittleEndian.PutUint32(pkt, uint32(os.Getpid()))
	if got, _, err := coll.Programs["Held"].Test(pkt); err != nil || int(got) != os.Getpid() {
		t.Errorf("with a deferred release: got %d (%v), want %d", got, err, os.Getpid())
	}
	pkt[4] = 200 // an index past the end of the packet
	if got, _, err := coll.Programs["Held"].Test(pkt); err != nil || got != 0 {
		t.Errorf("a panic while holding the task: got %d (%v), want 0", got, err)
	}
	pkt[4] = 0

	// 200,000 rounds of a loop: far more than the verifier would follow
	// one by one.
	for _, b := range []byte{0, 1, 7, 200} {
		pkt[0] = b
		got, _, err := coll.Programs["Sum"].Test(pkt)
		if err != nil {
			t.Fatal(err)
		}
		n := uint64(b) * 1000
		if want := uint32(n * (n - 1) / 2); b > 0 && got != want || b == 0 && got != 0 {
			t.Errorf("sum of the numbers below %d: got %d, want %d", n, got, want)
		}
	}
}

// TestSlices compares slices of the packet, of arrays and of map values in
// the kernel with plain Go, including where Go panics: the kernel program
// then returns 0.
func TestSlices(t *testing.T) {
	_, coll := load(t, "../internal/tests/slices")
	prog := coll.Programs["Run"]
	rng := rand.New(rand.NewSource(5))
	panics, results := 0, map[uint32]bool{}
	for range 3000 {
		pkt := make([]byte, 64)
		rng.Read(pkt)
		got, out, err := prog.Test(pkt)
		if err != nil {
			t.Fatal(err)
		}
		ctx := bpf.NewXDP(pkt)
		want := func() (ret uint32) {
			defer func() {
				if recover() != nil {
					ret = 0
				}
			}()
			return slices.Run(ctx)
		}()
		if got != want || !bytes.Equal(out, ctx.Packet()) {
			t.Fatalf("packet %x:\nkernel returned %#x and %x\nGo     returned %#x and %x", pkt, got, out, want, ctx.Packet())
		}
		if want == 0 {
			panics++
		}
		results[want] = true
	}
	if panics < 100 || panics > 2000 || len(results) < 1000 {
		t.Errorf("%d panics and %d different results in 3000 runs", panics, len(results))
	}
}

func TestResize(t *testing.T) {
	_, coll := load(t, "../internal/tests/resize")
	prog := coll.Programs["Run"]
	rng := rand.New(rand.NewSource(4))
	sizes := map[int]bool{}
	for range 400 {
		pkt := make([]byte, 64)
		rng.Read(pkt)
		got, out, err := prog.Test(pkt)
		if err != nil {
			t.Fatal(err)
		}
		ctx := bpf.NewXDP(pkt)
		want := resize.Run(ctx)
		if got != want || !bytes.Equal(out, ctx.Packet()) {
			t.Fatalf("packet %x:\nkernel returned %#x and %x\nGo     returned %#x and %x", pkt, got, out, want, ctx.Packet())
		}
		sizes[len(out)] = true
	}
	if len(sizes) < 5 {
		t.Errorf("only saw outgoing packet sizes %v", sizes)
	}
}

// TestMapTypes checks array, per-CPU array and longest-prefix-match maps.
func TestMapTypes(t *testing.T) {
	r, coll := load(t, "../internal/tests/maptypes")
	prog := coll.Programs["Run"]

	// Userland fills in the routes.
	routes := rt.NewMap[maptypes.Prefix, uint32](coll.Maps["Routes"])
	for prefix, hop := range map[maptypes.Prefix]uint32{
		{Bits: 8, Addr: [4]byte{10}}:           100,
		{Bits: 16, Addr: [4]byte{10, 1}}:       200,
		{Bits: 24, Addr: [4]byte{10, 1, 2}}:    300,
		{Bits: 32, Addr: [4]byte{10, 1, 2, 3}}: 400,
	} {
		if err := routes.Put(prefix, hop); err != nil {
			t.Fatal(err)
		}
	}

	sizes := map[uint32]uint64{}
	hits := map[uint32]uint32{}
	misses := uint64(0)
	for i, tc := range []struct {
		addr [4]byte
		hop  uint32
	}{
		{[4]byte{10, 9, 9, 9}, 100},
		{[4]byte{10, 1, 9, 9}, 200},
		{[4]byte{10, 1, 2, 9}, 300},
		{[4]byte{10, 1, 2, 3}, 400},
		{[4]byte{11, 1, 2, 3}, 0},
		{[4]byte{192, 168, 0, 1}, 0},
	} {
		pkt := make([]byte, 64)
		pkt[0], pkt[1] = byte(i*3), byte(i+1)
		copy(pkt[2:], tc.addr[:])
		got, _, err := prog.Test(pkt)
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.hop {
			t.Errorf("%v: got next hop %d, want %d", tc.addr, got, tc.hop)
		}
		sizes[uint32(pkt[0]&7)] += uint64(pkt[1])
		hits[uint32(pkt[0]&3)]++
		if tc.hop == 0 {
			misses++
		}
	}
	same(t, "Misses", get[uint64](newVars(t, r, coll), "Misses"), misses)

	// An array map has all its slots from the start; unused ones are zero.
	n := 0
	for k, v := range rt.NewMap[uint32, uint64](coll.Maps["Sizes"]).All() {
		n++
		if v != sizes[k] {
			t.Errorf("Sizes[%d] = %d, want %d", k, v, sizes[k])
		}
	}
	if n != 8 {
		t.Errorf("the array has %d slots, want 8", n)
	}
	for k, vals := range rt.NewPerCPUMap[uint32, uint32](coll.Maps["Hits"]).All() {
		if rt.Sum(vals) != hits[k] {
			t.Errorf("Hits[%d] = %d over all CPUs, want %d", k, rt.Sum(vals), hits[k])
		}
	}
}

// TestStacks records the kernel stack of a system call and reads it back.
func TestStacks(t *testing.T) {
	r, coll := load(t, "../internal/tests/stacks")
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	for range 3 {
		if _, err := coll.Programs["Run"].Run(&ebpf.RunOptions{Context: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	id := get[int64](newVars(t, r, coll), "Last")
	if id < 0 {
		t.Skipf("the kernel could not record a stack here (error %d)", id)
	}
	frames, ok := rt.NewStackMap(coll.Maps["Stacks"]).Lookup(id)
	if !ok || len(frames) == 0 {
		t.Fatalf("stack %d: no frames (found %v)", id, ok)
	}
	for _, pc := range frames {
		if pc < 0xffff000000000000 {
			t.Errorf("frame %#x is not a kernel address", pc)
		}
	}
	if n, _ := rt.NewMap[int64, uint64](coll.Maps["Counts"]).Get(id); n != 3 {
		t.Errorf("the stack was counted %d times, want 3: equal stacks must get the same id", n)
	}
	t.Logf("stack %d has %d frames", id, len(frames))
}

// TestPrintf runs a program that prints and looks for its lines in the
// kernel's trace buffer.
func TestPrintf(t *testing.T) {
	_, coll := load(t, "../internal/tests/printf")
	trace := ""
	for _, dir := range []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"} {
		if _, err := os.Stat(dir + "/trace"); err == nil {
			trace = dir + "/trace"
		}
	}
	if trace == "" {
		dir := t.TempDir()
		if err := syscall.Mount("tracefs", dir, "tracefs", 0, ""); err != nil {
			t.Skip("the program loads, but tracefs is not available to read its output:", err)
		}
		defer syscall.Unmount(dir, 0)
		trace = dir + "/trace"
	}
	pkt := make([]byte, 64)
	pkt[0], pkt[1], pkt[2], pkt[3], pkt[4] = 3, 0x2a, 42, 0xfd, 9
	if _, _, err := coll.Programs["Run"].Test(pkt); err != nil {
		t.Fatal(err)
	}
	out, err := os.ReadFile(trace)
	if err != nil {
		t.Skip("cannot read the trace buffer:", err)
	}
	for _, want := range []string{
		"printf-test -197 2a000000beef go2bpf|",
		"printf-test width 00042 -3  end 100%",
		"printf-test no values",
		"printf-test println 9 1 -7",
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("the trace buffer does not contain %q", want)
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
	for i := range 500 {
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
	same(t, "Stored", rt.NewVar[uint32](data, offset["Stored"]).Load(), maps.Stored)
	same(t, "Swapped", rt.NewVar[uint32](data, offset["Swapped"]).Load(), maps.Swapped)
	same(t, "Cas", rt.NewVar[uint32](data, offset["Cas"]).Load(), maps.Cas)
	same(t, "CasHits", rt.NewVar[uint64](data, offset["CasHits"]).Load(), maps.CasHits)
	same(t, "Typed", rt.NewVar[int32](data, offset["Typed"]).Load(), maps.Typed.Load())
	if maps.CasHits == 0 || maps.CasHits == 500 {
		t.Errorf("compare-and-swap succeeded %d times out of 500; expected a mix", maps.CasHits)
	}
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

	// Per-CPU maps: the test program ran on whichever CPUs the scheduler
	// picked, so the values of all CPUs together must give the Go value.
	perProto := map[uint8]uint64{}
	cpusUsed := map[int]bool{}
	for k, vals := range rt.NewPerCPUMap[uint8, uint64](coll.Maps["PerProto"]).All() {
		perProto[k] = rt.Sum(vals)
		for cpu, v := range vals {
			if v != 0 {
				cpusUsed[cpu] = true
			}
		}
	}
	if !reflect.DeepEqual(perProto, maps.PerProto) || len(perProto) == 0 {
		t.Errorf("PerProto: kernel %v, Go %v", perProto, maps.PerProto)
	}
	perFlow := rt.NewPerCPUMap[maps.Flow, maps.Stats](coll.Maps["PerFlow"])
	seen := 0
	for k, vals := range perFlow.All() {
		seen++
		var packets uint64
		for _, v := range vals {
			packets += v.Packets
		}
		if want := maps.PerFlow[k]; want == nil || packets != want.Packets {
			t.Errorf("PerFlow[%v]: kernel counts %d packets over all CPUs, Go %+v", k, packets, want)
		}
	}
	if seen != len(maps.PerFlow) || seen == 0 {
		t.Errorf("PerFlow: kernel has %d keys, Go has %d", seen, len(maps.PerFlow))
	}
	// Userland can write all CPUs' values and read them back.
	k := maps.Flow{Proto: 99, Port: 9}
	if err := perFlow.Put(k, []maps.Stats{{Packets: 5}, {Packets: 7}}[:min(2, perFlow.CPUs())]); err != nil {
		t.Fatal(err)
	}
	if vals, ok := perFlow.Get(k); !ok || len(vals) != perFlow.CPUs() || vals[0].Packets != 5 {
		t.Errorf("PerFlow round trip: got %+v, found %v", vals, ok)
	}
	t.Logf("per-CPU maps: %d CPUs possible, the program ran on %d", perFlow.CPUs(), len(cpusUsed))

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
	for i := range n {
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
	got := maps0.Collect(kernel.All())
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
		"bad.go:25:2: defer of a function literal that uses variables of the surrounding function",
		"defer in a loop is not supported",
		"builtin recover is not supported",
		"package-level variable counter: strings are not supported",
		"initial value of package-level variable start must be built from constants",
		"fmt.Sprint is not available in BPF",
		"key type string",
		"receiving from a channel",
		"floating point is not supported",
		"use a fixed-size array",
		"a slice that is sometimes the packet and sometimes not",
		"dangling returns a slice of an array on its own stack",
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
	for _, dir := range []string{"../examples/execsnoop", "../examples/xdpcount", "../examples/syscount", "../examples/hello", "../examples/mmsgcount", "../examples/xdpdns"} {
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
	r, coll := load(t, "../internal/tests/panics")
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
	call := func(i byte) []byte {
		pkt := make([]byte, 32)
		pkt[2] = i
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
		{"call in range", call(31), 1},
		{"panic inside a called function", call(40), 0},
	} {
		got, _, err := prog.Test(tc.pkt)
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.want || native(tc.pkt) != tc.want {
			t.Errorf("%s: kernel %d, Go %d, want %d", tc.name, got, native(tc.pkt), tc.want)
		}
	}
	// The run that panicked inside a called function must have stopped
	// there, not carried on in the caller.
	same(t, "runs that got past the call", get[uint32](newVars(t, r, coll), "Reached"), 1)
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

// TestKernelGen checks go2bpf -kernel: the declarations it writes for a few
// fields are the ones checked in and work in a program, and the ones it
// writes for whole structs are valid Go.
func TestKernelGen(t *testing.T) {
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		t.Skip("the kernel does not expose its type information:", err)
	}
	src, err := KernelStructs(spec, "kernelgen", []string{"task_struct:pid,tgid,comm,real_parent,mm", "mm_struct:start_stack"})
	if err != nil {
		t.Fatal(err)
	}
	checked, err := os.ReadFile("../internal/tests/kernelgen/kernel.go")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(src, checked) {
		t.Errorf("internal/tests/kernelgen/kernel.go differs from what go2bpf -kernel writes on this kernel:\n%s", src)
	}

	r, coll := load(t, "../internal/tests/kernelgen")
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
	if _, err := coll.Programs["Run"].Run(&ebpf.RunOptions{Context: make([]byte, 64)}); err != nil {
		t.Fatal(err)
	}
	same(t, "Runs", rt.NewVar[uint64](data, offset["Runs"]).Load(), 1)
	same(t, "Pid (thread id)", rt.NewVar[int32](data, offset["Pid"]).Load(), int32(syscall.Gettid()))
	same(t, "Tgid (process id)", rt.NewVar[int32](data, offset["Tgid"]).Load(), int32(os.Getpid()))
	same(t, "parent process id", rt.NewVar[int32](data, offset["ParentTgid"]).Load(), int32(os.Getppid()))
	if stack := rt.NewVar[uint64](data, offset["StartStack"]).Load(); stack == 0 {
		t.Error("the start of the stack, read through task.mm, is 0")
	}

	// Whole structs, with every field that has a Go equivalent.
	whole := []string{"task_struct", "mm_struct", "sk_buff", "sock", "sock_common", "file", "inode", "cred", "net_device", "list_head"}
	src, err = KernelStructs(spec, "whole", whole)
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "whole.go", src, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := new(types.Config).Check("whole", fset, []*ast.File{file}, nil)
	if err != nil {
		t.Fatalf("the generated declarations do not type-check: %v", err)
	}
	task, ok := pkg.Scope().Lookup("TaskStruct").Type().Underlying().(*types.Struct)
	if !ok || task.NumFields() < 50 {
		t.Fatalf("TaskStruct: %v", pkg.Scope().Lookup("TaskStruct"))
	}
	if n := strings.Count(string(src), "//bpf:kernel "); n != len(whole) {
		t.Errorf("%d //bpf:kernel structs, want %d", n, len(whole))
	}

	for _, bad := range []struct{ want, msg string }{
		{"no_such_struct", "no struct or union named no_such_struct"},
		{"task_struct:nope", "has no field nope"},
		{"task_struct:thread", "ask for it too"},
		{"task_struct:", "no fields after the colon"},
	} {
		if _, err := KernelStructs(spec, "p", []string{bad.want}); err == nil || !strings.Contains(err.Error(), bad.msg) {
			t.Errorf("%s: error %v, want one with %q", bad.want, err, bad.msg)
		}
	}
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

// TestLineInfo checks that programs carry their source lines and function
// names into the kernel, and that a verifier error quotes the Go line at
// fault.
func TestLineInfo(t *testing.T) {
	_, coll := load(t, "../internal/tests/arith")
	info, err := coll.Programs["Run"].Info()
	if err != nil {
		t.Fatal(err)
	}
	funcs, err := info.FuncInfos()
	if err != nil {
		t.Skip("cannot read function info back:", err)
	}
	names := map[string]bool{}
	for _, f := range funcs {
		names[f.Func.Name] = true
	}
	for _, want := range []string{"Run", "mix", "clamp", "sum", "fill"} {
		if !names[want] {
			t.Errorf("function %s is missing from the kernel's function info: %v", want, names)
		}
	}
	lines, err := info.LineInfos()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range lines {
		if l.Line.FileName() == "arith.go" && l.Line.LineNumber() > 0 && l.Line.Line() == "h = mix(h, uint64(sum(pkt, 12)))" {
			found = true
		}
	}
	if !found {
		t.Errorf("no line info quotes the source of arith.go (%d records)", len(lines))
	}

	// A program the verifier rejects.
	r, err := Compile("../internal/tests/reject")
	if err != nil {
		t.Fatal(err)
	}
	spec, err := r.CollectionSpec()
	if err != nil {
		t.Fatal(err)
	}
	_, err = ebpf.NewCollection(spec)
	var ve *ebpf.VerifierError
	if !errors.As(err, &ve) {
		t.Fatalf("expected a verifier error, got %v", err)
	}
	log := fmt.Sprintf("%+v", ve)
	t.Logf("\n%s", log)
	// Older kernels quote the source without the file and line suffix.
	for _, want := range []string{
		"; ctx.IngressIfindex++ // the XDP context is read-only",
		"; bump(ctx)",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("the verifier log does not quote %q", want)
		}
	}
}

// vars gives access to the package-level variables of a loaded package.
type vars struct {
	data   *ebpf.Memory
	offset map[string]int64
}

func newVars(t *testing.T, r *Result, coll *ebpf.Collection) vars {
	t.Helper()
	data, err := coll.Maps[DataMap].Memory()
	if err != nil {
		t.Fatal(err)
	}
	v := vars{data: data, offset: map[string]int64{}}
	for _, g := range r.Globals {
		v.offset[g.Name] = g.Offset
	}
	return v
}

func get[T any](v vars, name string) T { return rt.NewVar[T](v.data, v.offset[name]).Load() }

// loads counts the kernel struct fields read with a load instruction and
// the calls to bpf_probe_read_kernel.
func loads(p *Program) (direct, calls int) {
	for _, rl := range p.Relos {
		if rl.Offset {
			direct++
		}
	}
	for _, ins := range p.Insns {
		if ins.IsBuiltinCall() && ins.Constant == int64(asm.FnProbeReadKernel) {
			calls++
		}
	}
	return direct, calls
}

// TestTracing loads two tp_btf programs, checks that kernel struct fields
// are read with direct loads, attaches them and compares what they saw with
// what the operating system reports.
func TestTracing(t *testing.T) {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		t.Skip("the kernel does not expose its type information")
	}
	r, coll := load(t, "../internal/tests/tracing")

	// Scalar and pointer fields are direct loads; only the Comm array is
	// read with the helper.
	for _, p := range r.Progs {
		direct, calls := loads(p)
		want := map[string][2]int{"Enter": {5, 1}, "Exec": {3, 0}}[p.Name]
		if direct != want[0] || calls != want[1] {
			t.Errorf("%s: %d direct loads and %d bpf_probe_read_kernel calls, want %d and %d", p.Name, direct, calls, want[0], want[1])
		}
	}

	v := newVars(t, r, coll)
	rt.NewVar[uint32](v.data, v.offset["Target"]).Store(uint32(os.Getpid()))
	for _, name := range []string{"Enter", "Exec"} {
		l, err := link.AttachTracing(link.TracingOptions{Program: coll.Programs[name]})
		if err != nil {
			t.Fatalf("attach %s: %v", name, err)
		}
		defer l.Close()
	}

	// Any system call triggers Enter; running a command triggers Exec.
	cmd := exec.Command("/bin/true")
	if err := cmd.Run(); err != nil {
		t.Skip("cannot run /bin/true:", err)
	}

	tids := map[int32]bool{}
	entries, _ := os.ReadDir("/proc/self/task")
	for _, e := range entries {
		var tid int32
		fmt.Sscan(e.Name(), &tid)
		tids[tid] = true
	}
	comm, _ := os.ReadFile("/proc/self/comm")
	var wantComm [16]byte
	copy(wantComm[:], strings.TrimSpace(string(comm)))

	if get[uint64](v, "Enters") == 0 {
		t.Fatal("the sys_enter program never ran for this process")
	}
	same(t, "Tgid (process id)", get[int32](v, "Tgid"), int32(os.Getpid()))
	same(t, "parent process id", get[int32](v, "ParentTgid"), int32(os.Getppid()))
	same(t, "Comm", get[[16]byte](v, "Comm"), wantComm)
	if pid := get[int32](v, "Pid"); !tids[pid] {
		t.Errorf("Pid %d is not a thread of this process (%v)", pid, tids)
	}

	same(t, "Execs", get[uint64](v, "Execs"), 1)
	same(t, "pid of the command", get[int32](v, "ExecPid"), int32(cmd.Process.Pid))
	same(t, "old pid of the command", get[int32](v, "ExecOldPid"), int32(cmd.Process.Pid))
}

// TestFentry attaches to the entry and return of do_sys_openat2 and checks
// the arguments and result the programs saw. Some kernels refuse fentry
// programs altogether; the test is skipped there.
func TestFentry(t *testing.T) {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		t.Skip("the kernel does not expose its type information")
	}
	r, err := Compile("../internal/tests/fentry")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range r.Progs {
		direct, calls := loads(p)
		want := map[string]int{"Open": 3, "Opened": 1}[p.Name]
		if direct != want || calls != 0 {
			t.Errorf("%s: %d direct loads and %d bpf_probe_read_kernel calls, want %d and 0", p.Name, direct, calls, want)
		}
	}
	spec, err := r.CollectionSpec()
	if err != nil {
		t.Fatal(err)
	}
	coll, err := ebpf.NewCollection(spec)
	if ve, ok := errors.AsType[*ebpf.VerifierError](err); ok {
		t.Fatalf("verifier rejected the program:\n%+v", ve)
	}
	if err != nil {
		t.Skip("this kernel does not load fentry programs:", err)
	}
	defer coll.Close()

	v := newVars(t, r, coll)
	rt.NewVar[uint32](v.data, v.offset["Target"]).Store(uint32(os.Getpid()))
	for _, name := range []string{"Open", "Opened"} {
		l, err := link.AttachTracing(link.TracingOptions{Program: coll.Programs[name]})
		if err != nil {
			t.Skipf("this kernel cannot attach %s: %v", name, err)
		}
		defer l.Close()
	}

	fd, err := syscall.Open(filepath.Join(t.TempDir(), "f"), syscall.O_WRONLY|syscall.O_CREAT, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)

	same(t, "Opens", get[uint64](v, "Opens"), 1)
	same(t, "open_how.mode", get[uint64](v, "Mode"), 0o640)
	same(t, "dfd", get[int32](v, "Dfd"), -100) // AT_FDCWD
	if flags := get[uint64](v, "Flags"); flags&uint64(syscall.O_WRONLY|syscall.O_CREAT) != uint64(syscall.O_WRONLY|syscall.O_CREAT) {
		t.Errorf("open_how.flags = %#x, want O_WRONLY|O_CREAT set", flags)
	}
	same(t, "Returns", get[uint64](v, "Returns"), 1)
	same(t, "result (the new file descriptor)", get[int64](v, "Result"), int64(fd))
}

// TestSKB runs a TC program and a cgroup socket-buffer program in the
// kernel and as plain Go, comparing results, outgoing packets and maps.
func TestSKB(t *testing.T) {
	_, coll := load(t, "../internal/tests/skb")
	rng := rand.New(rand.NewSource(5))
	verdicts := map[uint32]int{}
	for i := range 500 {
		pkt := make([]byte, 64)
		rng.Read(pkt)
		if i%8 != 0 {
			pkt[12], pkt[13] = 0x08, 0x00 // IPv4
		}
		pkt[14] = 0x45
		pkt[23] &= 3 // few protocols
		if i%3 == 0 {
			pkt[15], pkt[22] = 0xfc, byte(i%4) // marked, with a small TTL
		}

		got, out, err := coll.Programs["Ingress"].Test(pkt)
		if err != nil {
			t.Fatal(err)
		}
		ctx := bpf.NewSKB(pkt)
		want := uint32(skb.Ingress(ctx))
		if got != want || !bytes.Equal(out, ctx.Packet()) {
			t.Fatalf("tc, packet %x:\nkernel returned %d and %x\nGo     returned %d and %x", pkt, got, out, want, ctx.Packet())
		}
		verdicts[got]++

		if pkt[12] != 0x08 || pkt[13] != 0x00 {
			continue // the cgroup program only sees IP packets
		}
		got, _, err = coll.Programs["Egress"].Test(pkt)
		if err != nil {
			t.Fatal(err)
		}
		// The kernel hands a cgroup program the packet without its
		// Ethernet header.
		if want := uint32(skb.Egress(bpf.NewSKB(pkt[14:]))); got != want {
			t.Fatalf("cgroup_skb, packet %x: kernel returned %d, Go %d", pkt, got, want)
		}
	}
	if verdicts[0] == 0 || verdicts[2] == 0 {
		t.Errorf("the TC program gave verdicts %v; expected both pass and drop", verdicts)
	}
	equal(t, "ByProto", rt.NewMap[uint8, uint64](coll.Maps["ByProto"]), skb.ByProto)
	equal(t, "Egressed", rt.NewMap[uint8, uint64](coll.Maps["Egressed"]), skb.Egressed)

	// Attach the TC program to the loopback interface and send a packet.
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip("no loopback interface:", err)
	}
	l, err := link.AttachTCX(link.TCXOptions{Program: coll.Programs["Ingress"], Interface: lo.Index, Attach: ebpf.AttachTCXIngress})
	if err != nil {
		t.Skip("the programs run, but this kernel cannot attach to tcx:", err)
	}
	defer l.Close()
	byProto := rt.NewMap[uint8, uint64](coll.Maps["ByProto"])
	before, _ := byProto.Get(17)
	conn, err := net.Dial("udp", "127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	conn.Write([]byte("hello"))
	conn.Close()
	time.Sleep(50 * time.Millisecond)
	if after, _ := byProto.Get(17); after <= before {
		t.Errorf("the attached TC program did not count the UDP packet (%d before, %d after)", before, after)
	}
}

// cgroup2 returns the path of a cgroup v2 hierarchy, mounting one if needed.
func cgroup2(t *testing.T) string {
	t.Helper()
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err == nil {
		return "/sys/fs/cgroup"
	}
	dir := t.TempDir()
	if err := syscall.Mount("none", dir, "cgroup2", 0, ""); err != nil {
		t.Skip("no cgroup v2 hierarchy and cannot mount one:", err)
	}
	t.Cleanup(func() { syscall.Unmount(dir, 0) })
	return dir
}

// TestCgroup attaches a connect4 program to the root cgroup and checks that
// it sees this process connect.
func TestCgroup(t *testing.T) {
	r, coll := load(t, "../internal/tests/cgroup")
	v := newVars(t, r, coll)
	rt.NewVar[uint32](v.data, v.offset["Target"]).Store(uint32(os.Getpid()))

	l, err := link.AttachCgroup(link.CgroupOptions{Path: cgroup2(t), Program: coll.Programs["Connect"], Attach: ebpf.AttachCGroupInet4Connect})
	if err != nil {
		t.Skip("the program loads, but cannot be attached to the cgroup:", err)
	}
	defer l.Close()

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()

	same(t, "Connects", get[uint64](v, "Connects"), 1)
	same(t, "port connected to", get[uint16](v, "LastPort"), uint16(ln.Addr().(*net.TCPAddr).Port))
	same(t, "address connected to", get[uint32](v, "LastIP"), 0x7f000001)
}

// TestUprobe compiles a small C program, attaches to one of its functions
// and runs it.
func TestUprobe(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("the test program reads amd64 registers")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler to build a program to probe")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "prog.c")
	os.WriteFile(src, []byte(`
__attribute__((noinline)) long target(long x) { return x * 2 + 1; }
int main(void) {
	volatile long sum = 0;
	for (long i = 1; i <= 5; i++) sum += target(i * 1000);
	return sum == 0;
}`), 0o644)
	bin := filepath.Join(dir, "prog")
	if out, err := exec.Command(cc, "-O1", "-o", bin, src).CombinedOutput(); err != nil {
		t.Skipf("cannot build the program to probe: %v\n%s", err, out)
	}

	r, coll := load(t, "../internal/tests/uprobe")
	ex, err := link.OpenExecutable(bin)
	if err != nil {
		t.Fatal(err)
	}
	enter, err := ex.Uprobe("target", coll.Programs["Enter"], nil)
	if err != nil {
		t.Skip("the programs load, but the uprobe cannot be attached:", err)
	}
	defer enter.Close()
	exit, err := ex.Uretprobe("target", coll.Programs["Exit"], nil)
	if err != nil {
		t.Skip("the programs load, but the uretprobe cannot be attached:", err)
	}
	defer exit.Close()

	if err := exec.Command(bin).Run(); err != nil {
		t.Fatal(err)
	}
	v := newVars(t, r, coll)
	same(t, "Calls", get[uint64](v, "Calls"), 5)
	same(t, "last argument", get[uint64](v, "LastArg"), 5000)
	same(t, "Returns", get[uint64](v, "Returns"), 5)
	same(t, "last result", get[uint64](v, "LastResult"), 10001)
}

// TestProfile samples this process with a perf event program and checks
// that it recorded user stacks.
func TestProfile(t *testing.T) {
	r, coll := load(t, "../internal/tests/profile")
	v := newVars(t, r, coll)
	rt.NewVar[uint32](v.data, v.offset["Target"]).Store(uint32(os.Getpid()))

	p, err := rt.AttachProfile(coll.Programs["Sample"], 997)
	if err != nil {
		t.Skip("the program loads, but perf events are not available:", err)
	}
	// Keep a CPU busy for a while.
	x := uint64(1)
	for end := time.Now().Add(300 * time.Millisecond); time.Now().Before(end); {
		for range 1000 {
			x = x*6364136223846793005 + 1442695040888963407
		}
	}
	p.Close()

	samples := get[uint64](v, "Samples")
	if samples == 0 {
		t.Fatalf("no samples in 300ms at 997 Hz (x=%d)", x)
	}
	stacks := rt.NewStackMap(coll.Maps["Stacks"])
	mine, deepest := uint64(0), 0
	for id, n := range rt.NewMap[int64, uint64](coll.Maps["Counts"]).All() {
		mine += n
		if frames, ok := stacks.Lookup(id); ok {
			deepest = max(deepest, len(frames))
		}
	}
	if mine == 0 || deepest == 0 {
		t.Errorf("%d samples, but %d of this process with stacks up to %d frames", samples, mine, deepest)
	}
	t.Logf("%d samples, %d of this process, user stacks up to %d frames", samples, mine, deepest)
}

// TestGeneratedCode generates the userland file for every test package and
// example and type-checks it together with the package, without writing it
// to disk. This covers the attach helpers of all program types.
func TestGeneratedCode(t *testing.T) {
	if testing.Short() {
		t.Skip("type-checking every package takes a while")
	}
	dirs, _ := filepath.Glob("../internal/tests/*")
	examples, _ := filepath.Glob("../examples/*")
	for _, dir := range append(dirs, examples...) {
		if filepath.Base(dir) == "bad" {
			continue
		}
		r, err := Compile(dir)
		if err != nil {
			if strings.Contains(err.Error(), "build constraints exclude all Go files") {
				continue // a package for another architecture
			}
			t.Errorf("%s: %v", dir, err)
			continue
		}
		src, err := r.Generate()
		if err != nil {
			t.Errorf("%s: %v", dir, err)
			continue
		}
		abs, _ := filepath.Abs(dir)
		pkgs, err := packages.Load(&packages.Config{
			Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles |
				packages.NeedImports | packages.NeedTypes | packages.NeedSyntax | packages.NeedTypesInfo,
			Dir:     dir,
			Overlay: map[string][]byte{filepath.Join(abs, GenName): src},
		}, ".")
		if err != nil {
			t.Fatal(err)
		}
		for _, pkg := range pkgs {
			for _, e := range pkg.Errors {
				t.Errorf("%s: generated code does not compile: %v", dir, e)
			}
		}
	}
}

// dnsWire is a domain name as it is in a packet: "a.example.org", or "" for
// the root.
func dnsWire(name string) []byte {
	var w []byte
	if name != "" {
		for _, label := range strings.Split(name, ".") {
			w = append(w, byte(len(label)))
			w = append(w, label...)
		}
	}
	return append(w, 0)
}

// dnsQuery builds a DNS query in an Ethernet, IPv4 or IPv6, and UDP frame.
// extra follows the question and holds additional records.
func dnsQuery(v6 bool, name []byte, qtype uint16, extra []byte, additional byte) []byte {
	pkt := []byte{1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 0x08, 0x00}
	if v6 {
		pkt[12], pkt[13] = 0x86, 0xdd
		pkt = append(pkt, 0x60, 0, 0, 0, 0, 0, 17, 9)
		pkt = append(pkt, []byte{0xfd, 15: 1}...) // fd00::1
		pkt = append(pkt, []byte{0xfd, 15: 2}...) // fd00::2
	} else {
		pkt = append(pkt, 0x45, 0, 0, 0, 0x12, 0x34, 0, 0, 9, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2)
	}
	udp := len(pkt)
	pkt = append(pkt, 0x30, 0x39, 0, 53, 0, 0, 0xff, 0xff)                     // UDP 12345 -> 53
	pkt = append(pkt, 0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, additional) // DNS: id, RD, one question
	pkt = append(pkt, name...)
	pkt = binary.BigEndian.AppendUint16(pkt, qtype)
	pkt = binary.BigEndian.AppendUint16(pkt, 1)
	pkt = append(pkt, extra...)

	binary.BigEndian.PutUint16(pkt[udp+4:], uint16(len(pkt)-udp))
	if v6 {
		binary.BigEndian.PutUint16(pkt[18:], uint16(len(pkt)-udp))
	} else {
		binary.BigEndian.PutUint16(pkt[16:], uint16(len(pkt)-14))
	}
	return pkt
}

// onesSum is the ones' complement sum of b, as used by the IP checksums.
func onesSum(b []byte, sum uint32) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return uint16(sum)
}

// TestDNS runs queries through the kernel side of the xdpdns example. That
// side sends whatever userland stored, so the stored replies are random
// bytes here; what is checked is that the right one is found, and that the
// packet around it is right.
func TestDNS(t *testing.T) {
	r, coll := load(t, "../examples/xdpdns")
	prog := coll.Programs["serve"]
	// run is prog.Test with room for a reply much larger than the query.
	run := func(pkt []byte) (uint32, []byte, error) {
		opts := &ebpf.RunOptions{Data: pkt, DataOut: make([]byte, 2048)}
		ret, err := prog.Run(opts)
		return ret, opts.DataOut, err
	}

	rng := rand.New(rand.NewSource(7))
	random := func(n int) []byte {
		b := make([]byte, n)
		rng.Read(b)
		return b
	}
	head := []byte{0x84, 0x03, 0, 1, 0, 2, 0, 3, 0, 4} // flags and counts

	// answers: a main.Answer per question.
	answer := func(name string, qtype uint16, data []byte, size int) {
		key := make([]byte, 259)
		n := copy(key, dnsWire(name))
		binary.BigEndian.PutUint16(key[n:], qtype)
		key[n+3] = 1
		val := make([]byte, 508)
		copy(val, head)
		binary.LittleEndian.PutUint16(val[10:], uint16(size))
		copy(val[12:], data)
		if err := coll.Maps["answers"].Put(key, val); err != nil {
			t.Fatal(err)
		}
	}
	// nodes: a main.Node per name, under the name backwards.
	node := func(name string, wild bool, self, below []byte, selfSize int) {
		w := dnsWire(name)
		key := make([]byte, 260)
		binary.LittleEndian.PutUint32(key, uint32(8*len(w)))
		for i, c := range w {
			key[4+len(w)-1-i] = c
		}
		val := make([]byte, 516)
		binary.LittleEndian.PutUint16(val, uint16(len(w)))
		if wild {
			val[2] = 1
		}
		copy(val[4:], head)
		binary.LittleEndian.PutUint16(val[14:], uint16(selfSize))
		copy(val[16:], self)
		copy(val[260:], head)
		binary.LittleEndian.PutUint16(val[270:], uint16(len(below)))
		copy(val[272:], below)
		if err := coll.Maps["nodes"].Put(key, val); err != nil {
			t.Fatal(err)
		}
	}

	var (
		a4, a6, mx = random(16), random(28), random(101)
		big        = random(495) // with the question, more than 512 bytes
		star       = random(16)
		orgSelf    = random(60)
		orgBelow   = random(61)
		subSelf    = random(70)
		subBelow   = random(71)
		wSelf      = random(40)
		wBelow     = random(41)
		bBelow     = random(30)
		rootSelf   = random(20)
		rootBelow  = random(21)
	)
	answer("example.org", 1, a4, len(a4))
	answer("example.org", 28, a6, len(a6))
	answer("example.org", 15, mx, len(mx))
	answer("example.org", 16, nil, 0xffff) // too large: userland answers
	answer("big.example.org", 16, big, len(big))
	answer("*.w.example.org", 1, star, len(star))
	node("example.org", false, orgSelf, orgBelow, len(orgSelf))
	node("sub.example.org", false, subSelf, subBelow, len(subSelf))
	node("w.example.org", true, wSelf, wBelow, len(wSelf))
	node("b.example.org", false, nil, bBelow, 0xffff)
	node("big.example.org", false, nil, nil, 0)
	node("", false, rootSelf, rootBelow, len(rootSelf))

	// EDNS: the root name, type OPT, a UDP size, extended result code,
	// version, flags and the length of the options.
	opt := func(size uint16, do bool, options []byte) []byte {
		o := []byte{0, 0, 41, byte(size >> 8), byte(size), 0, 0, 0, 0, 0, byte(len(options))}
		if do {
			o[7] = 0x80
		}
		return append(o, options...)
	}
	cookie := []byte{0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8}
	weird := append([]byte{3, 'x', 1, 'b'}, dnsWire("example.org")...) // one label, x\001b

	type query struct {
		what  string
		name  []byte
		qtype uint16
		extra []byte
		want  []byte // the stored reply to expect; nil: passed on
	}
	queries := []query{
		{"a record", dnsWire("example.org"), 1, nil, a4},
		{"another type", dnsWire("example.org"), 28, nil, a6},
		{"an odd length", dnsWire("example.org"), 15, nil, mx},
		{"mixed case", dnsWire("eXample.ORG"), 1, nil, a4},
		{"with EDNS", dnsWire("example.org"), 1, opt(4096, false, nil), a4},
		{"with EDNS, DO and a cookie", dnsWire("example.org"), 28, opt(1232, true, cookie), a6},
		{"a type the name has not", dnsWire("example.org"), 99, nil, orgSelf},
		{"a type the name has not, EDNS", dnsWire("sub.example.org"), 1, opt(512, false, nil), subSelf},
		{"a name that does not exist", dnsWire("nope.example.org"), 1, nil, orgBelow},
		{"one far below", dnsWire("a.b.c.d.e.f.g.nope.example.org"), 1, opt(4096, true, nil), orgBelow},
		{"below another name", dnsWire("x.Sub.example.org"), 28, nil, subBelow},
		{"a wildcard", dnsWire("foo.w.example.org"), 1, nil, star},
		{"a wildcard for several labels", dnsWire("a.b.W.example.org"), 1, opt(4096, false, nil), star},
		{"a wildcard without that type", dnsWire("foo.w.example.org"), 15, nil, wBelow},
		{"the name with the wildcard", dnsWire("w.example.org"), 1, nil, wSelf},
		{"the root", dnsWire(""), 2, nil, rootSelf},
		{"below the root only", dnsWire("example.com"), 1, nil, rootBelow},
		{"a large reply with EDNS", dnsWire("big.example.org"), 16, opt(1232, false, nil), big},
		{"a large reply, small EDNS size", dnsWire("big.example.org"), 16, opt(100, false, nil), nil},
		{"a large reply without EDNS", dnsWire("big.example.org"), 16, nil, nil},
		{"a reply left to userland", dnsWire("example.org"), 16, nil, nil},
		{"a name left to userland", dnsWire("b.example.org"), 1, nil, nil},
		{"a label that only looks like b.example.org", weird, 1, nil, nil},
		{"a later version of EDNS", dnsWire("example.org"), 1, []byte{0, 0, 41, 16, 0, 0, 1, 0, 0, 0, 0}, nil},
		{"an additional record that is not OPT", dnsWire("example.org"), 1, []byte{0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 0}, nil},
		{"a name longer than a name can be", dnsWire(strings.Repeat("abcdefgh.", 30) + "org"), 1, nil, nil},
	}
	var want [4]uint64 // main.Exact, Self, Below and Wild
	for _, v6 := range []bool{false, true} {
		udp := 34
		if v6 {
			udp = 54
		}
		for _, q := range queries {
			what := fmt.Sprintf("v6=%v, %s", v6, q.what)
			additional := byte(0)
			if q.extra != nil {
				additional = 1
			}
			pkt := dnsQuery(v6, q.name, q.qtype, q.extra, additional)
			ret, out, err := run(pkt)
			if err != nil {
				t.Fatal(err)
			}
			if q.want == nil {
				if ret != 2 || !bytes.Equal(out, pkt) {
					t.Errorf("%s: verdict %d, want XDP_PASS with the packet unchanged", what, ret)
				}
				continue
			}
			if ret != 3 {
				t.Errorf("%s: verdict %d, want XDP_TX", what, ret)
				continue
			}
			edns := len(q.extra) > 0
			question := pkt[udp+20 : udp+20+len(q.name)+4]

			// The DNS message: the id of the query, the stored header
			// with "recursion desired" copied in, the question as it was
			// asked, the stored data, and an OPT record if there was one.
			msg := []byte{0xab, 0xcd, head[0] | 1}
			msg = append(msg, head[1:]...)
			msg = append(msg, question...)
			msg = append(msg, q.want...)
			if edns {
				msg[11]++ // one more additional record
				do := q.extra[7] & 0x80
				msg = append(msg, 0, 0, 41, 0x04, 0xd0, 0, 0, do, 0, 0, 0)
			}
			if len(out) != udp+8+len(msg) {
				t.Errorf("%s: reply of %d bytes, want %d", what, len(out), udp+8+len(msg))
				continue
			}
			if !bytes.Equal(out[udp+8:], msg) {
				t.Errorf("%s: DNS message\n% x, want\n% x", what, out[udp+8:], msg)
			}

			// Sent back to where it came from, with the right lengths
			// and checksums.
			if !bytes.Equal(out[:12], []byte{2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1}) {
				t.Errorf("%s: MAC addresses % x", what, out[:12])
			}
			var pseudo uint32 // the checksum's share of the IP header
			if v6 {
				if !bytes.Equal(out[22:38], pkt[38:54]) || !bytes.Equal(out[38:54], pkt[22:38]) {
					t.Errorf("%s: IPv6 addresses not swapped", what)
				}
				if n := int(binary.BigEndian.Uint16(out[18:])); n != len(out)-udp {
					t.Errorf("%s: IPv6 payload length %d, want %d", what, n, len(out)-udp)
				}
				pseudo = uint32(onesSum(out[22:54], 0))
			} else {
				if !bytes.Equal(out[26:34], []byte{10, 0, 0, 2, 10, 0, 0, 1}) {
					t.Errorf("%s: IPv4 addresses % x", what, out[26:34])
				}
				if n := int(binary.BigEndian.Uint16(out[16:])); n != len(out)-14 {
					t.Errorf("%s: IP length %d, want %d", what, n, len(out)-14)
				}
				if onesSum(out[14:34], 0) != 0xffff {
					t.Errorf("%s: bad IP checksum", what)
				}
				pseudo = uint32(onesSum(out[26:34], 0))
			}
			if !bytes.Equal(out[udp:udp+4], []byte{0, 53, 0x30, 0x39}) {
				t.Errorf("%s: ports % x", what, out[udp:udp+4])
			}
			if n := int(binary.BigEndian.Uint16(out[udp+4:])); n != len(out)-udp {
				t.Errorf("%s: UDP length %d, want %d", what, n, len(out)-udp)
			}
			if binary.BigEndian.Uint16(out[udp+6:]) == 0 || onesSum(out[udp:], pseudo+17+uint32(len(out)-udp)) != 0xffff {
				t.Errorf("%s: bad UDP checksum", what)
			}

			switch {
			case bytes.Equal(q.want, star):
				want[3]++
			case bytes.Equal(q.want, a4), bytes.Equal(q.want, a6), bytes.Equal(q.want, mx), bytes.Equal(q.want, big):
				want[0]++
			case bytes.Equal(q.want, orgSelf), bytes.Equal(q.want, subSelf), bytes.Equal(q.want, wSelf), bytes.Equal(q.want, rootSelf):
				want[1]++
			default:
				want[2]++
			}
		}

		// What is not a query for us is passed on untouched.
		for name, change := range map[string]func(p []byte){
			"another port":   func(p []byte) { p[udp+3] = 54 },
			"TCP":            func(p []byte) { p[23], p[20] = 6, 6 },
			"a response":     func(p []byte) { p[udp+10] |= 0x80 },
			"another opcode": func(p []byte) { p[udp+10] |= 0x10 },
			"two questions":  func(p []byte) { p[udp+13] = 2 },
			"an answer":      func(p []byte) { p[udp+15] = 1 },
			"two additional": func(p []byte) { p[udp+19] = 2 },
			"class CH":       func(p []byte) { p[len(p)-1] = 3 },
			"compression":    func(p []byte) { p[udp+20] = 0xc0 },
			"ARP":            func(p []byte) { p[12], p[13] = 0x08, 0x06 },
		} {
			pkt := dnsQuery(v6, dnsWire("example.org"), 1, nil, 0)
			change(pkt)
			if ret, out, err := run(pkt); err != nil || ret != 2 || !bytes.Equal(out, pkt) {
				t.Errorf("v6=%v %s: verdict %d (%v), want XDP_PASS with the packet unchanged", v6, name, ret, err)
			}
		}
		// A query cut short must be passed on too, not dropped.
		pkt := dnsQuery(v6, dnsWire("example.org"), 1, opt(4096, false, nil), 1)
		for cut := 1; cut < 30; cut++ {
			if ret, _, err := run(pkt[:len(pkt)-cut]); err != nil || ret != 2 {
				t.Errorf("v6=%v, %d bytes short: verdict %d (%v), want XDP_PASS", v6, cut, ret, err)
			}
		}
	}

	// The counters say where each answer came from.
	data, err := coll.Maps[DataMap].Memory()
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range r.Globals {
		if g.Name == "served" {
			same(t, "counters", rt.NewVar[[4]uint64](data, g.Offset).Load(), want)
		}
	}
}
