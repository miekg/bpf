package compiler

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	maps0 "maps"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/miekg/bpf"
	"github.com/miekg/bpf/internal/tests/arith"
	"github.com/miekg/bpf/internal/tests/closures"
	"github.com/miekg/bpf/internal/tests/cmps"
	"github.com/miekg/bpf/internal/tests/conv"
	"github.com/miekg/bpf/internal/tests/deferred"
	"github.com/miekg/bpf/internal/tests/each"
	"github.com/miekg/bpf/internal/tests/edges"
	"github.com/miekg/bpf/internal/tests/funcs"
	"github.com/miekg/bpf/internal/tests/global"
	"github.com/miekg/bpf/internal/tests/ifaces"
	"github.com/miekg/bpf/internal/tests/ips"
	"github.com/miekg/bpf/internal/tests/klib"
	"github.com/miekg/bpf/internal/tests/lang"
	"github.com/miekg/bpf/internal/tests/loops"
	"github.com/miekg/bpf/internal/tests/maps"
	"github.com/miekg/bpf/internal/tests/maptypes"
	"github.com/miekg/bpf/internal/tests/moremaps"
	"github.com/miekg/bpf/internal/tests/mutex"
	"github.com/miekg/bpf/internal/tests/panics"
	"github.com/miekg/bpf/internal/tests/progs"
	"github.com/miekg/bpf/internal/tests/recov"
	"github.com/miekg/bpf/internal/tests/resize"
	"github.com/miekg/bpf/internal/tests/skb"
	"github.com/miekg/bpf/internal/tests/slicefn"
	"github.com/miekg/bpf/internal/tests/slices"
	"github.com/miekg/bpf/internal/tests/socks"
	"github.com/miekg/bpf/internal/tests/sprintf"
	"github.com/miekg/bpf/internal/tests/stdsrc"
	"github.com/miekg/bpf/internal/tests/strrange"
	"github.com/miekg/bpf/internal/tests/strs"
	"github.com/miekg/bpf/internal/tests/timers"
	"github.com/miekg/bpf/internal/tests/utf"
	"github.com/miekg/bpf/rt"
	"golang.org/x/tools/go/packages"
)

// compiled keeps what Compile gave for a directory. A package is compiled
// for its own test, for the generated code and for the object file, and
// every time is a run of the go command to list its packages, which is most
// of what these tests wait for.
var compiled sync.Map // directory to func() (*Result, error)

// TestMain tells the garbage collector how much memory there is. A compile
// makes a great deal of garbage, the packages of a program are parsed,
// checked and turned into SSA every time, and what compileOnce keeps stays.
// Left alone the heap may grow to twice what is alive, which is more than
// the virtual machines of the kernel tests have: the tests were killed
// there, without a word, when the memory ran out. With a limit the
// collector runs more often as the heap gets near it, and not before.
func TestMain(m *testing.M) {
	debug.SetMemoryLimit(768 << 20)
	os.Exit(m.Run())
}

// compileOnce is Compile, which is done once for a directory.
func compileOnce(dir string) (*Result, error) {
	f, _ := compiled.LoadOrStore(dir, sync.OnceValues(func() (*Result, error) { return Compile(dir) }))
	return f.(func() (*Result, error))()
}

// load compiles the package in dir and loads it into the kernel, which runs
// the verifier over every program.
func load(t *testing.T, dir string) (*Result, *ebpf.Collection) {
	t.Helper()
	r, err := compileOnce(dir)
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

// TestCmp runs package cmp and the builtin clear in the kernel and as plain
// Go on the same packets.
func TestCmp(t *testing.T) {
	_, coll := load(t, "../internal/tests/cmps")
	prog := coll.Programs["Run"]
	rng := rand.New(rand.NewSource(6))
	results := map[uint32]bool{}
	for range 3000 {
		pkt := make([]byte, 64)
		rng.Read(pkt)
		if rng.Intn(4) == 0 {
			copy(pkt[24:32], pkt[16:24]) // the two strings alike, or one the start of the other
		}
		got, out, err := prog.Test(pkt)
		if err != nil {
			t.Fatal(err)
		}
		ctx := bpf.NewXDP(pkt)
		want := cmps.Run(ctx)
		if got != want || !bytes.Equal(out, ctx.Packet()) {
			t.Fatalf("packet %x:\nkernel returned %#x and %x\nGo     returned %#x and %x", pkt, got, out, want, ctx.Packet())
		}
		results[want] = true
	}
	if len(results) < 2000 {
		t.Errorf("%d different results in 3000 runs", len(results))
	}
}

// TestSliceFuncs runs package slices of the standard library in the kernel
// and as plain Go on the same packets.
func TestSliceFuncs(t *testing.T) {
	_, coll := load(t, "../internal/tests/slicefn")
	prog := coll.Programs["Run"]
	rng := rand.New(rand.NewSource(8))
	panics, results := 0, map[uint32]bool{}
	for range 3000 {
		pkt := make([]byte, 64)
		rng.Read(pkt)
		switch rng.Intn(6) {
		case 0:
			copy(pkt[24:40], pkt[8:24]) // slices that are equal
		case 1:
			clear(pkt[8:40]) // and numbers that are
		case 2:
			for i := 8; i < 56; i++ {
				pkt[i] |= 0x80 // below zero, as signed numbers
			}
		}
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
			return slicefn.Run(ctx)
		}()
		if got != want || want != 0 && !bytes.Equal(out, ctx.Packet()) {
			t.Fatalf("packet %x:\nkernel returned %#x and %x\nGo     returned %#x and %x", pkt, got, out, want, ctx.Packet())
		}
		if want == 0 {
			panics++
		}
		results[want] = true
	}
	if panics < 50 || panics > 1000 || len(results) < 2000 {
		t.Errorf("%d panics and %d different results in 3000 runs", panics, len(results))
	}
}

// TestSprintf formats text into arrays in the kernel and as plain Go and
// compares what is in them.
func TestSprintf(t *testing.T) {
	_, coll := load(t, "../internal/tests/sprintf")
	prog := coll.Programs["Run"]
	rng := rand.New(rand.NewSource(11))
	results := map[uint32]bool{}
	for range 1000 {
		pkt := make([]byte, 64)
		rng.Read(pkt)
		if rng.Intn(4) == 0 {
			clear(pkt[8:14]) // a short number, and a short name
			clear(pkt[18:24])
		}
		got, _, err := prog.Test(pkt)
		if err != nil {
			t.Fatal(err)
		}
		if want := sprintf.Run(bpf.NewXDP(pkt)); got != want {
			t.Fatalf("packet %x: kernel returned %#x, Go %#x", pkt, got, want)
		}
		results[got] = true
	}
	if len(results) < 900 {
		t.Errorf("%d different results in 1000 runs", len(results))
	}
}

// TestMutex takes the lock in map values, in the kernel and as plain Go, and
// reads the values from userland.
func TestMutex(t *testing.T) {
	_, coll := load(t, "../internal/tests/mutex")
	rng := rand.New(rand.NewSource(12))
	panics, results := 0, map[uint32]bool{}
	for range 1000 {
		pkt := make([]byte, 16+rng.Intn(40))
		rng.Read(pkt)
		for name, fn := range map[string]func(*bpf.XDP) uint32{"Run": mutex.Run, "Deferred": mutex.Deferred} {
			got, _, err := coll.Programs[name].Test(pkt)
			if err != nil {
				t.Fatal(err)
			}
			want := func() (ret uint32) {
				defer func() {
					if recover() != nil {
						ret = 0
					}
				}()
				return fn(bpf.NewXDP(pkt))
			}()
			if got != want {
				t.Fatalf("%s: packet %x: kernel returned %#x, Go %#x", name, pkt, got, want)
			}
			if want == 0 {
				panics++
			}
			results[got] = true
		}
	}
	if len(results) < 800 || panics < 100 {
		t.Errorf("%d different results and %d panics in 1000 runs", len(results), panics)
	}
	// Userland sees the numbers, and a lock that is not held.
	flows := rt.NewMap[uint32, mutex.Stat](coll.Maps["Flows"])
	for key, want := range mutex.Flows {
		got, ok := flows.Get(key)
		if !ok {
			t.Fatalf("flow %d is not in the kernel's map", key)
		}
		if got.Packets != want.Packets || got.Bytes != want.Bytes {
			t.Errorf("flow %d: the kernel has %d packets and %d bytes, Go %d and %d", key, got.Packets, got.Bytes, want.Packets, want.Bytes)
		}
	}
}

// TestStrconv parses numbers out of text in the kernel and as plain Go, and
// passes errors around.
func TestStrconv(t *testing.T) {
	_, coll := load(t, "../internal/tests/conv")
	prog := coll.Programs["Run"]
	rng := rand.New(rand.NewSource(13))
	words := []string{"", "0", "-0", "+", "-", "12", "-128", "127", "128", "-129", "255", "256", "65535", "65536", "1", "2",
		"9223372036854775807", "9223372036854775808", "-9223372036854775808", "-9223372036854775809",
		"18446744073709551615", "18446744073709551616", "99999999999999999999", "99999999999999999999x",
		"x9", "1x", "ff", "FF", "fg", "7fffffff", "80000000", "-80000000", "-80000001", "zz", "1_000", " 1", "1 ",
		"+5", "--5", "+-5", "0x10", "101", "102", "777", "778", "-777", "ffffffffffffffff", "10000000000000000",
		"1111111111111111111111111111111", "0000000000000000000000000000007", "3w", "3W", "3x", "-", "00", "080"}
	const chars = "0123456789abcdefABCDEFzZ+-_ x"
	results := map[uint32]bool{}
	for range 4000 {
		pkt := make([]byte, 64)
		rng.Read(pkt[:8])
		w := words[rng.Intn(len(words))]
		if rng.Intn(3) == 0 {
			b := make([]byte, rng.Intn(24))
			for i := range b {
				b[i] = chars[rng.Intn(len(chars))]
				if rng.Intn(3) > 0 {
					b[i] = chars[rng.Intn(10)]
				}
			}
			w = string(b)
		}
		pkt[0] = byte(len(w))
		copy(pkt[8:], w)
		got, _, err := prog.Test(pkt)
		if err != nil {
			t.Fatal(err)
		}
		if want := conv.Run(bpf.NewXDP(pkt)); got != want {
			t.Fatalf("%q: kernel returned %#x, Go %#x", w, got, want)
		}
		results[got] = true
	}
	if len(results) < 500 {
		t.Errorf("%d different results in 4000 runs", len(results))
	}
}

// TestRecover panics and recovers in the kernel and as plain Go.
func TestRecover(t *testing.T) {
	_, coll := load(t, "../internal/tests/recov")
	rng := rand.New(rand.NewSource(14))
	results := map[uint32]int{}
	for range 2000 {
		pkt := make([]byte, 16+rng.Intn(48))
		rng.Read(pkt)
		if rng.Intn(8) == 0 {
			pkt[3] = 9
		}
		for name, fn := range map[string]func(*bpf.XDP) uint32{"Run": recov.Run, "Plain": recov.Plain} {
			got, _, err := coll.Programs[name].Test(pkt)
			if err != nil {
				t.Fatal(err)
			}
			if want := fn(bpf.NewXDP(pkt)); got != want {
				t.Fatalf("%s: packet %x: kernel returned %#x, Go %#x", name, pkt, got, want)
			}
			results[got]++
		}
	}
	if results[77] < 200 || results[77] > 1500 || len(results) < 1000 {
		t.Errorf("%d different results in 2000 runs, of which %d recovered in Run", len(results), results[77])
	}
}

// TestTimers sets timers with time.AfterFunc in the kernel and as plain Go,
// and compares what their functions have counted once they have gone off.
func TestTimers(t *testing.T) {
	r, coll := load(t, "../internal/tests/timers")
	data, err := coll.Maps[DataMap].Memory()
	if err != nil {
		t.Fatal(err)
	}
	kernel := map[string]*rt.Var[uint32]{}
	for _, g := range r.Globals {
		kernel[g.Name] = rt.NewVar[uint32](data, g.Offset)
	}
	for _, what := range []byte{1, 2, 3, 4, 5, 6, 0} {
		pkt := make([]byte, 16)
		pkt[0] = what
		got, _, err := coll.Programs["Run"].Test(pkt)
		if err != nil {
			t.Fatal(err)
		}
		if want := timers.Run(bpf.NewXDP(pkt)); got != want {
			t.Errorf("case %d: kernel returned %d, Go %d", what, got, want)
		}
	}
	time.Sleep(500 * time.Millisecond)
	for name, want := range map[string]uint32{
		"Ticks":  atomic.LoadUint32(&timers.Ticks),
		"Bumps":  atomic.LoadUint32(&timers.Bumps),
		"Never":  atomic.LoadUint32(&timers.Never),
		"Sweeps": atomic.LoadUint32(&timers.Sweeps),
	} {
		if got := kernel[name].Load(); got != want {
			t.Errorf("%s: the kernel counted %d, Go %d", name, got, want)
		}
	}
	if n := atomic.LoadUint32(&timers.Ticks); n != 3 {
		t.Errorf("tick ran %d times as plain Go, want 3", n)
	}
	// What the timer function took out of the map is gone on both sides.
	seen := rt.NewMap[uint32, uint64](coll.Maps["Seen"])
	for k := uint32(1); k <= 3; k++ {
		got, there := seen.Get(k)
		want, ok := timers.Seen[k]
		if there != ok || got != want {
			t.Errorf("Seen[%d]: the kernel has %d (%v), Go %d (%v)", k, got, there, want, ok)
		}
	}
	if len(timers.Seen) != 1 {
		t.Errorf("as plain Go %d entries are left, want 1", len(timers.Seen))
	}
}

// TestFuncs runs a program that passes functions to functions, in the
// kernel and as plain Go on random packets. Where Go panics the kernel must
// have returned 0.
func TestFuncs(t *testing.T) {
	_, coll := load(t, "../internal/tests/funcs")
	native := func(pkt []byte) (res uint32) {
		defer func() {
			if recover() != nil {
				res = 0
			}
		}()
		return funcs.Run(bpf.NewXDP(pkt))
	}
	rng := rand.New(rand.NewSource(31))
	panicked := 0
	seen := map[byte]int{}
	for range 4000 {
		p := make([]byte, 24+rng.Intn(40))
		rng.Read(p)
		got, _, err := coll.Programs["Run"].Test(p)
		if err != nil {
			t.Fatal(err)
		}
		want := native(bytes.Clone(p))
		if got != want {
			t.Fatalf("packet %x (case %d): kernel returned %#x, Go %#x", p, p[0]%20, got, want)
		}
		if want == 0 {
			panicked++
		}
		seen[p[0]%20]++
	}
	if len(seen) != 20 || panicked < 50 || panicked > 1000 {
		t.Errorf("%d cases seen, %d runs panicked", len(seen), panicked)
	}
}

// TestIfaces runs a program with interfaces, type switches and errors that
// are told apart, in the kernel and as plain Go on random packets. Where Go
// panics the kernel must have returned 0.
func TestIfaces(t *testing.T) {
	_, coll := load(t, "../internal/tests/ifaces")
	native := func(pkt []byte) (res uint32) {
		defer func() {
			if recover() != nil {
				res = 0
			}
		}()
		return ifaces.Run(bpf.NewXDP(pkt))
	}
	rng := rand.New(rand.NewSource(37))
	panicked := 0
	seen := map[byte]int{}
	for i := range 6000 {
		p := make([]byte, 24+rng.Intn(40))
		rng.Read(p)
		if i%3 == 0 {
			// Numbers, as text: some fit a byte and some do not.
			copy(p[8:14], strconv.Itoa(rng.Intn(600)))
			p[8+rng.Intn(6)] = 0
		}
		got, _, err := coll.Programs["Run"].Test(p)
		if err != nil {
			t.Fatal(err)
		}
		want := native(bytes.Clone(p))
		if got != want {
			t.Fatalf("packet %x (case %d): kernel returned %#x, Go %#x", p, p[0]%12, got, want)
		}
		if want == 0 {
			panicked++
		}
		seen[p[0]%12]++
	}
	if len(seen) != 12 || panicked < 300 || panicked > 2500 {
		t.Errorf("%d cases seen, %d runs panicked", len(seen), panicked)
	}
}

// TestLibrary compiles a program that calls functions of another package,
// package pkt, and runs it in the kernel and as plain Go on UDP datagrams
// over IPv4 and IPv6, and on what is not one.
func TestLibrary(t *testing.T) {
	_, coll := load(t, "../internal/tests/klib")
	rng := rand.New(rand.NewSource(15))
	results := map[uint32]bool{}
	udps := 0
	for range 2000 {
		n := 14 + rng.Intn(150)
		p := make([]byte, n)
		rng.Read(p)
		switch rng.Intn(4) {
		case 0, 1: // UDP over IPv4
			if n >= 46 {
				p[12], p[13], p[14], p[23] = 0x08, 0x00, 0x45, 17
				p[20], p[21] = p[20]&0xc0, 0
			}
		case 2: // UDP over IPv6
			if n >= 66 {
				p[12], p[13], p[20] = 0x86, 0xdd, 17
			}
		case 3: // IP, of some kind
			if p[0]&1 == 0 {
				p[12], p[13] = 0x08, 0x00
			} else {
				p[12], p[13] = 0x86, 0xdd
			}
		}
		got, out, err := coll.Programs["Run"].Test(p)
		if err != nil {
			t.Fatal(err)
		}
		ctx := bpf.NewXDP(bytes.Clone(p))
		want := klib.Run(ctx)
		if got != want || !bytes.Equal(out, ctx.Packet()) {
			t.Fatalf("packet %x:\nkernel returned %#x and %x\nGo     returned %#x and %x", p, got, out, want, ctx.Packet())
		}
		if want&2 != 0 {
			udps++
		}
		results[want] = true
	}
	if udps < 500 || len(results) < 1500 {
		t.Errorf("%d datagrams and %d different results in 2000 runs", udps, len(results))
	}
}

// TestUTF8 runs a program that uses unicode/utf8, which the compiler takes
// from klib/utf8, in the kernel and as plain Go with the standard library's
// own, on text that is mostly but not quite UTF-8.
func TestUTF8(t *testing.T) {
	_, coll := load(t, "../internal/tests/utf")
	rng := rand.New(rand.NewSource(41))
	seen := map[uint32]bool{}
	for range 5000 {
		p := make([]byte, 32+rng.Intn(8))
		rng.Read(p)
		var text []byte
		for len(text) < 16 {
			switch rng.Intn(8) {
			case 0:
				text = append(text, byte(rng.Intn(256)))
			case 1:
				text = append(text, 0)
			case 2, 3:
				text = append(text, byte(1+rng.Intn(127)))
			default:
				text = utf8.AppendRune(text, rune(rng.Intn(0x11000)<<uint(rng.Intn(5))))
			}
		}
		copy(p[16:32], text)
		got, _, err := coll.Programs["Run"].Test(p)
		if err != nil {
			t.Fatal(err)
		}
		if want := utf.Run(bpf.NewXDP(bytes.Clone(p))); got != want {
			t.Fatalf("packet %x (case %d): kernel returned %#x, Go %#x", p, p[0]%6, got, want)
		}
		seen[got] = true
	}
	if len(seen) < 3000 {
		t.Errorf("%d different results in 5000 runs", len(seen))
	}
}

// TestNetip runs a program that uses net/netip, which the compiler takes
// from klib/netip, in the kernel and as plain Go with the standard library's
// own. Then it reads the maps the kernel filled, with addresses as keys,
// through package rt, and compares them with the ones Go filled.
func TestNetip(t *testing.T) {
	_, coll := load(t, "../internal/tests/ips")
	native := func(pkt []byte) (res uint32) {
		defer func() {
			if recover() != nil {
				res = 0
			}
		}()
		return ips.Run(bpf.NewXDP(pkt))
	}
	rng := rand.New(rand.NewSource(43))
	special := [][]byte{{127, 0, 0, 1}, {10, 1, 2, 3}, {172, 16, 0, 1}, {192, 168, 1, 1}, {169, 254, 1, 1}, {224, 0, 0, 1}, {0, 0, 0, 0}, {255, 255, 255, 255}}
	panicked := 0
	for range 8000 {
		p := make([]byte, 40+rng.Intn(8))
		rng.Read(p)
		switch rng.Intn(4) {
		case 0:
			copy(p[4:], special[rng.Intn(len(special))])
		case 1:
			// Few addresses, so that they are seen more than once.
			p[4], p[5], p[6], p[7] = 10, 0, 0, byte(rng.Intn(8))
			clear(p[8:20])
		case 2:
			copy(p[4:20], []byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(rng.Intn(4))})
		}
		if rng.Intn(2) == 0 {
			copy(p[20:24], p[4:8])
		}
		got, _, err := coll.Programs["Run"].Test(p)
		if err != nil {
			t.Fatal(err)
		}
		want := native(bytes.Clone(p))
		if got != want {
			t.Fatalf("packet %x (case %d): kernel returned %#x, Go %#x", p, p[0]%8, got, want)
		}
		if want == 0 {
			panicked++
		}
	}
	if panicked < 100 {
		t.Errorf("%d runs panicked", panicked)
	}

	seen := rt.NewMap[netip.Addr, uint32](coll.Maps["Seen"])
	n := 0
	for addr, count := range seen.All() {
		if want := ips.Seen[addr]; want != count {
			t.Errorf("%v was seen %d times by the kernel, %d times by Go", addr, count, want)
		}
		n++
	}
	if n != len(ips.Seen) || n < 20 {
		t.Errorf("the kernel has seen %d addresses, Go %d", n, len(ips.Seen))
	}
	for addr, want := range ips.Seen {
		if got, ok := seen.Get(addr); !ok || got != want {
			t.Errorf("%v: the kernel has %d %v, Go %d", addr, got, ok, want)
		}
	}
	flows := rt.NewMap[ips.Flow, uint64](coll.Maps["Flows"])
	n = 0
	for k, v := range flows.All() {
		if want := ips.Flows[k]; want != v {
			t.Errorf("flow %+v: the kernel has %d, Go %d", k, v, want)
		}
		n++
	}
	if n != len(ips.Flows) || n < 20 {
		t.Errorf("the kernel has %d flows, Go %d", n, len(ips.Flows))
	}
	// And the other way: an address Go puts in is one the kernel finds.
	probe := netip.MustParseAddr("2001:db8::7")
	if err := seen.Put(probe, 41); err != nil {
		t.Fatal(err)
	}
	p := make([]byte, 40)
	p[0], p[1] = 5, 2
	copy(p[4:20], probe.AsSlice())
	if got, _, err := coll.Programs["Run"].Test(p); err != nil || got != 5<<24|0x100+42 {
		t.Errorf("an address put in from Go: the kernel returned %#x, %v", got, err)
	}
}

// TestStringRange runs loops over the runes of strings in the kernel and
// as plain Go: strings that are constants, text in the packet and text in
// memory, with bytes that are not UTF-8 among them.
func TestStringRange(t *testing.T) {
	_, coll := load(t, "../internal/tests/strrange")
	native := func(pkt []byte) (res uint32) {
		defer func() {
			if recover() != nil {
				res = 0
			}
		}()
		return uint32(strrange.Run(bpf.NewXDP(pkt)))
	}
	const chars = "aeiou0123456789  hello\xc3\xb6\xe4\xb8\x96\xf0\x9f\x98\x80\xff\xc3"
	rng := rand.New(rand.NewSource(59))
	seen := map[byte]int{}
	for i := range 6000 {
		p := make([]byte, 40+rng.Intn(8))
		rng.Read(p)
		if i%4 != 0 { // text, mostly, with runes cut off at the ends
			at := rng.Intn(len(chars))
			for j := 8; j < 34; j++ {
				if rng.Intn(5) == 0 {
					at = rng.Intn(len(chars))
				}
				p[j] = chars[at%len(chars)]
				at++
			}
		}
		got, _, err := coll.Programs["Run"].Test(p)
		if err != nil {
			t.Fatal(err)
		}
		if want := native(bytes.Clone(p)); got != want {
			t.Fatalf("packet %x (case %d): kernel returned %#x, Go %#x", p, p[0]%strrange.Cases, got, want)
		}
		if got != 0 {
			seen[p[0]%strrange.Cases]++
		}
	}
	if len(seen) != strrange.Cases {
		t.Errorf("only %d of %d cases ran without a panic: %v", len(seen), strrange.Cases, seen)
	}

	// And in a program that has no iterator for its loops.
	for range 500 {
		p := make([]byte, 30)
		rng.Read(p)
		at := rng.Intn(len(chars))
		for j := 14; j < 30; j++ {
			p[j] = chars[(at+j)%len(chars)]
		}
		got, _, err := coll.Programs["Plain"].Test(p)
		if err != nil {
			t.Fatal(err)
		}
		// The kernel takes the Ethernet header off what a socket filter sees.
		if want := uint32(strrange.Plain(bpf.NewSKB(bytes.Clone(p[14:])))); got != want {
			t.Fatalf("packet %x: the plain loop returned %#x in the kernel, %#x in Go", p, got, want)
		}
	}
}

// TestStdSource runs the functions that are compiled from the standard
// library's own source in the kernel and as plain Go, on random packets.
func TestStdSource(t *testing.T) {
	_, coll := load(t, "../internal/tests/stdsrc")
	native := func(pkt []byte) (res uint32) {
		defer func() {
			if recover() != nil {
				res = 0
			}
		}()
		return uint32(stdsrc.Run(bpf.NewXDP(pkt)))
	}
	const chars = "abcdef0123456789 hello, w\xc3\xb6rld\x00\x7f"
	rng := rand.New(rand.NewSource(53))
	seen := map[byte]int{}
	for i := range 6000 {
		p := make([]byte, 40+rng.Intn(8))
		rng.Read(p)
		if i%3 == 0 { // text, mostly
			for j := 8; j < 24; j++ {
				p[j] = chars[rng.Intn(len(chars))]
			}
		}
		got, _, err := coll.Programs["Run"].Test(p)
		if err != nil {
			t.Fatal(err)
		}
		if want := native(bytes.Clone(p)); got != want {
			t.Fatalf("packet %x (case %d): kernel returned %#x, Go %#x", p, p[0]%stdsrc.Cases, got, want)
		}
		if got != 0 {
			seen[p[0]%stdsrc.Cases]++
		}
	}
	if len(seen) != stdsrc.Cases {
		t.Errorf("only %d of %d cases ran without a panic: %v", len(seen), stdsrc.Cases, seen)
	}
}

// TestEdges runs a program of corner cases, an interface that nothing is
// ever put into and a call with more than five words among them, in the
// kernel and as plain Go on random packets. Where Go panics the kernel must
// have returned 0.
func TestEdges(t *testing.T) {
	_, coll := load(t, "../internal/tests/edges")
	native := func(pkt []byte) (res uint32) {
		defer func() {
			if recover() != nil {
				res = 0
			}
		}()
		return edges.Run(bpf.NewXDP(pkt))
	}
	rng := rand.New(rand.NewSource(47))
	panicked := 0
	seen := map[byte]int{}
	for range 4000 {
		p := make([]byte, 24+rng.Intn(16))
		rng.Read(p)
		got, _, err := coll.Programs["Run"].Test(p)
		if err != nil {
			t.Fatal(err)
		}
		want := native(bytes.Clone(p))
		if got != want {
			t.Fatalf("packet %x (case %d): kernel returned %#x, Go %#x", p, p[0]%8, got, want)
		}
		if want == 0 {
			panicked++
		}
		seen[p[0]%8]++
	}
	if len(seen) != 8 || panicked < 300 || panicked > 2500 {
		t.Errorf("%d cases seen, %d runs panicked", len(seen), panicked)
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
	missing := []string{
		"printf-test -197 2a000000beef go2bpf|",
		"printf-test width 00042 -3  end 100%",
		"printf-test no values",
		"printf-test println 9 1 -7",
	}
	// The trace buffer is the one the whole machine shares. A reader of
	// trace_pipe takes lines out of it, and a busy writer pushes them out,
	// so one run and one look is not enough: print and look again until
	// every line has been seen once.
	for try := 0; try < 50 && len(missing) > 0; try++ {
		if try > 0 {
			time.Sleep(20 * time.Millisecond)
		}
		if _, _, err := coll.Programs["Run"].Test(pkt); err != nil {
			t.Fatal(err)
		}
		out, err := os.ReadFile(trace)
		if err != nil {
			t.Skip("cannot read the trace buffer:", err)
		}
		still := missing[:0]
		for _, want := range missing {
			if !strings.Contains(string(out), want) {
				still = append(still, want)
			}
		}
		missing = still
	}
	if len(missing) == 0 {
		return
	}
	if on, err := os.ReadFile(strings.TrimSuffix(trace, "trace") + "tracing_on"); err == nil && strings.TrimSpace(string(on)) == "0" {
		t.Skip("the program loads, but tracing is switched off (tracing_on is 0)")
	}
	for _, want := range missing {
		t.Errorf("the trace buffer never contained %q; is something reading trace_pipe?", want)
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
	same(t, "Mask", rt.NewVar[uint32](data, offset["Mask"]).Load(), maps.Mask)
	same(t, "Flags", rt.NewVar[uint64](data, offset["Flags"]).Load(), maps.Flags)
	same(t, "Fresh", rt.NewVar[uint32](data, offset["Fresh"]).Load(), maps.Fresh)
	same(t, "SeenBits", rt.NewVar[uint64](data, offset["SeenBits"]).Load(), maps.SeenBits.Load())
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

// TestDirectives checks the table of directives against what is written
// about them: every one is in the manual and, for a program, named in the
// documentation of its context in package bpf.
func TestDirectives(t *testing.T) {
	manual, err := os.ReadFile("../docs/manual.md")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, "..", nil, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	docs := map[string]string{} // of the types of package bpf
	for _, file := range pkgs["bpf"].Files {
		for _, decl := range file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, spec := range gd.Specs {
				ts := spec.(*ast.TypeSpec)
				docs[ts.Name.Name] += gd.Doc.Text() + ts.Doc.Text()
			}
		}
	}
	seen := map[string]bool{}
	for _, d := range Directives {
		if seen[d.Name] {
			t.Errorf("//bpf:%s is in the table twice", d.Name)
		}
		seen[d.Name] = true
		if !bytes.Contains(manual, []byte("`//bpf:"+d.Name)) && !bytes.Contains(manual, []byte("`"+d.Name+"`")) {
			t.Errorf("//bpf:%s is not in the manual", d.Name)
		}
		if d.On != "program" {
			continue
		}
		for _, ctx := range strings.Split(d.Context, ", ") {
			ctx, _, _ = strings.Cut(strings.TrimPrefix(ctx, "or "), " ")
			if ctx == "a" {
				continue // a struct of your own
			}
			doc, ok := docs[ctx]
			if !ok {
				t.Errorf("//bpf:%s: package bpf has no type %s", d.Name, ctx)
			} else if !strings.Contains(doc, "//bpf:"+d.Name) {
				t.Errorf("the documentation of bpf.%s does not name //bpf:%s", ctx, d.Name)
			}
		}
	}
	var out bytes.Buffer
	PrintDirectives(&out)
	for name := range seen {
		if !strings.Contains(out.String(), "//bpf:"+name) {
			t.Errorf("//bpf:%s is not printed", name)
		}
	}

	// Programs without a directive: the compiler says which to write.
	_, err = Compile("../internal/tests/bad/untagged")
	if err == nil {
		t.Fatal("a package without directives compiles")
	}
	for _, want := range []string{
		"count takes a *bpf.XDP: write //bpf:xdp above it",
		"shape takes a *bpf.SKB: write //bpf:tc, //bpf:socket_filter or //bpf:cgroup_skb above it",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in:\n%v", want, err)
		}
	}
	if strings.Contains(err.Error(), "helper") {
		t.Errorf("a plain function is taken for a program:\n%v", err)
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
		"directives.go:9:1: //bpf:xdp goes above a func(ctx *bpf.XDP) int, and dirContext takes a *bpf.SKB, which is the context of //bpf:tc, //bpf:socket_filter or //bpf:cgroup_skb",
		"directives.go:14:1: //bpf:lru goes above a map, not above a function",
		"directives.go:17:1: unknown directive //bpf:xpd (did you mean //bpf:xdp?); go2bpf -directives lists the ones there are",
		"directives.go:22:5: //bpf:xdp goes above a program, not above a map (which takes //bpf:lru, //bpf:percpu, //bpf:array, //bpf:lpm or //bpf:bloom)",
		"defer in a loop is not supported",
		"package-level variable counter: a string cannot be stored",
		"initial value of package-level variable start must be built from constants",
		"fmt.Sprint is not available in BPF",
		"map slots: the slots of a //bpf:array map cannot be deleted; store the zero value instead",
		"cmp.Or picks between integers in BPF, not string",
		"strings.Trim: the set of characters has to be a constant in BPF",
		"strings.IndexAny: the set of characters has to be ASCII in BPF",
		"slices.Reverse works on slices of integers in BPF",
		"slices.Index works on slices of integers in BPF",
		"bpf.Sprintf writes into an array of bytes",
		"the format of bpf.Sprintf must be a constant string",
		"a sync.Mutex only works in the value of a map",
		"this calls the kernel or a function while a sync.Mutex is held",
		"this return leaves a sync.Mutex locked",
		"strconv.ParseInt: the base and the number of bits have to be constants in BPF",
		"errs.go:21:23: Error of an error is not there in BPF",
		"ifaces.go:37:23: a ifBox cannot be put in an interface in BPF, only a pointer or an integer",
		"ifaces.go:40:26: name: a method that is called through an interface cannot return a slice or a string",
		"ifaces.go:41:2: package-level variable ifKept: an interface value can be a local variable, a parameter or a result",
		"ifaces.go:45:2: package-level variable ifMoved: an error variable is set to errors.New where it is declared, and nowhere else",
		"ifaces.go:31:37: an error is what errors.New gives in BPF: a type of your own cannot be one",
		"lib.go:8:27: lib.seen: maps and channels are declared in the package of the program, not in a library",
		"std.go:18:27: net/netip.ParseAddr is not available in BPF",
		"std.go:19:48: (net/netip.Addr).Zone is not available in BPF",
		"std.go:33:20: encoding/hex.Decode is not available in BPF",
		"std.go:34:17: slices.SortFunc is not available in BPF",
		"std.go:35:55: (time.Duration).Seconds is not available in BPF",
		"time.AfterFunc does not work in a TracePoint program",
		"time.AfterFunc takes a function of this package, or a function literal that uses no variables",
		"Stop and Reset work on a timer in the function that got it from time.AfterFunc",
		"map recent: a value with a sync.Mutex needs a plain map or a //bpf:array one",
		"key type string",
		"receiving from a channel",
		"floating point is not supported",
		"use a fixed-size array",
		"a slice that is sometimes the packet and sometimes not",
		"dangling returns a slice of an array on its own stack",
		"maps and channels must be package-level variables",
		"map perTask: the key must be a task_struct the kernel handed to the program",
		"map perMM: the kernel cannot keep data with a mm_struct",
		"map perEvent: a pointer as key must point to a //bpf:kernel struct",
		"a range loop can make at most 8388608 rounds",
		"a function literal that uses variables of the function around it can only be called, deferred or passed to a function",
		"funcs.go:18:23: a function can only be called or passed to a function in BPF: it cannot be stored, returned or chosen at run time",
		"funcs.go:26:16: a function can only be called or passed to a function",
		"funcs.go:21:16: a function that is passed to another must be known where it is passed",
		"funcs.go:22:16: a function that is passed to another must be known where it is passed",
		"funcs.go:24:11: a function can only be called or passed to a function",
		"funcs.go:24:12: a function that is called must be known when compiling",
		"funcs.go:9:56: a function can only be called or passed to a function",
		"a function literal can use a slice or string variable of the function around it, but not assign to it",
		"map routes: the kernel cannot go through the entries of this kind of map",
		"a range over a map inside a range over a map is not supported",
		"a slice of an array of this function cannot be made or assigned in a range over a map",
		"strings can only be compared with == and !=",
		"a string cannot be converted to a slice",
		"strings cannot be joined",
		"bad.go:97:4: a string cannot be stored",
		"only a slice of bytes can be converted to a string",
		"receiving from queue would wait until there is something in it",
		"map set: nothing can be taken out of a //bpf:bloom set",
		"map set: the kernel cannot go through the entries of this kind of map",
		"map notASet: a //bpf:bloom map is a set, map[K]struct{}",
		"map nested: the maps in a map of maps are put there from userland",
		"map nested: the kernel cannot go through a map that comes out of a map of maps",
		"stages: a program in an array can only be called from the function of the program itself",
		"stages: the call does not come back, so its result can only be returned",
		"stages: a test of a program slot against nil must be followed at once by the call",
		"helpers: slot 1: notAProgram is not a program",
		"map sockets: a socket cannot be taken out of the map as a value",
		"map sockets: sockets are put in by a sockops program, as sockets[k] = ctx.Sock(), or from userland",
		"bpf.SkAssign is for //bpf:sk_lookup programs",
		"//bpf:sk_msg nosuch: nosuch is not a map of sockets",
		"this helper may sleep, which only a sleepable program can do",
		"a socket filter cannot reach into the packet; copy what it needs out with bpf.SkbLoad",
		"bpf.SeqWrite is for //bpf:iter programs",
		"//bpf:xdp.s: only fentry, fexit, lsm, uprobe, uretprobe and iter programs can be sleepable",
		"//bpf:global gSlice: parameter b is a slice, which the kernel cannot check a caller against",
		"//bpf:global gText: parameter s is a string",
		"//bpf:global gPointers: parameter c must point to integers, arrays or structs of them",
		"//bpf:global gKernel: parameter t points into the kernel",
		"//bpf:global gMany: a global function has at most five parameters",
		"//bpf:global gResult: a result of a global function is an integer, an array or a struct of them, not []byte",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing error %q", want)
		}
	}
}

// TestExamples compiles the examples, loads them (which runs the verifier)
// and checks that the checked-in generated files are current.
func TestExamples(t *testing.T) {
	for _, dir := range []string{
		"../examples/execsnoop", "../examples/xdpcount", "../examples/syscount", "../examples/hello", "../examples/mmsgcount",
		"../examples/systime", "../examples/tasks", "../examples/tcplife", "../examples/portrange", "../examples/xdpblock",
	} {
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
		{"task_struct:thread", "is a struct thread_struct, which has to be declared as well"},
		{"task_struct:thread", "go2bpf -kernel task_struct:thread thread_struct:"},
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
	r, err := compileOnce("../internal/tests/fentry")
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
		r, err := compileOnce(dir)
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

// TestStrings runs the same program in the kernel and as plain Go, on
// packets that hold words from a small vocabulary.
func TestStrings(t *testing.T) {
	_, coll := load(t, "../internal/tests/strs")
	prog := coll.Programs["Run"]
	more := map[string]func(*bpf.XDP) uint32{"Search": strs.Search, "Parts": strs.Parts, "More": strs.More}
	rng := rand.New(rand.NewSource(9))
	words := []string{"GET", "PUT", "POST", "HEAD", "bash", "ba", "sshd", "sh", ".conf", "a.conf", "x y", "", "hello", "GETX",
		"get", "Bash", " x y ", "\tsh \r\n", "  ", "o", "=", "mode=", "a", ".", "sh.sh", "x", "\v\f", "n.n", "aXa", "AxA",
		"shshsh", "fast", "mode=fast", "0123456789abcdef", "               x", "x               ", "sh            sh"}
	panics, results := 0, map[uint32]bool{}
	for range 3000 {
		pkt := make([]byte, 64)
		rng.Read(pkt[:8])
		for _, at := range []int{8, 24, 40} {
			if rng.Intn(8) == 0 {
				rng.Read(pkt[at : at+16]) // no word, and maybe no zero
			} else {
				copy(pkt[at:], words[rng.Intn(len(words))])
			}
		}
		switch rng.Intn(8) {
		case 0, 1:
			copy(pkt[24:40], pkt[8:24])
		case 2:
			// The second word somewhere in the first.
			clear(pkt[24:40])
			copy(pkt[24:24+1+rng.Intn(3)], pkt[8+rng.Intn(4):24])
		}
		// Go folds case and trims white space as Unicode has them, BPF
		// as ASCII does: the programs leave those out when told that
		// there is more than ASCII in the packet.
		pkt[5] &^= 1
		for _, b := range pkt[8:56] {
			if b >= 0x80 {
				pkt[5] |= 1
			}
		}
		for name, fn := range more {
			got, _, err := coll.Programs[name].Test(pkt)
			if err != nil {
				t.Fatal(err)
			}
			if want := fn(bpf.NewXDP(bytes.Clone(pkt))); got != want {
				t.Fatalf("%s: packet %x (%q): kernel returned %#x, Go %#x", name, pkt, pkt[8:], got, want)
			}
		}
		got, _, err := prog.Test(pkt)
		if err != nil {
			t.Fatal(err)
		}
		want := func() (ret uint32) {
			defer func() {
				if recover() != nil {
					ret = 0
				}
			}()
			return strs.Run(bpf.NewXDP(bytes.Clone(pkt)))
		}()
		if got != want {
			t.Fatalf("packet %x (%q): kernel returned %#x, Go %#x", pkt, pkt[8:], got, want)
		}
		if want == 0 {
			panics++
		}
		results[want] = true
	}
	if panics < 100 || panics > 2500 || len(results) < 300 {
		t.Errorf("%d panics and %d different results in 3000 runs", panics, len(results))
	}
}

// TestStorage keeps state with tasks, in maps keyed by a kernel object, and
// reads it from userland through a pidfd.
func TestStorage(t *testing.T) {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		t.Skip("the kernel does not expose its type information")
	}
	r, coll := load(t, "../internal/tests/storage")
	for _, m := range r.Maps {
		want, obj := ebpf.TaskStorage, "task_struct"
		if m.Name == "groups" {
			want, obj = ebpf.CgroupStorage, "cgroup"
		}
		if m.Type != want || m.Object != obj {
			t.Errorf("map %s has type %v and object %q", m.Name, m.Type, m.Object)
		}
	}
	type state struct {
		Calls uint64
		First int64
		Name  [16]byte
	}
	states := rt.NewStorage[state](coll.Maps["states"])
	counts := rt.NewStorage[uint64](coll.Maps["counts"])
	seen := rt.NewStorage[bool](coll.Maps["seen"])

	pid := os.Getpid()
	if _, ok := states.Process(pid); ok {
		t.Fatal("there is a value before the program ran")
	}
	v := newVars(t, r, coll)
	rt.NewVar[uint32](v.data, v.offset["Target"]).Store(uint32(pid))
	l, err := link.AttachTracing(link.TracingOptions{Program: coll.Programs["Enter"]})
	if err != nil {
		t.Fatalf("attach: %v", err)
	}
	for range 10 {
		syscall.Getppid()
	}
	s, ok := states.Process(pid)
	if !ok {
		t.Fatal("no value for this process")
	}
	comm, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	var name [16]byte
	copy(name[:], strings.TrimSpace(string(comm)))
	same(t, "Name", s.Name, name)
	if s.Calls < 10 || s.Calls > 100000 {
		t.Errorf("%d calls counted, want at least the 10 made here", s.Calls)
	}
	named := get[uint64](v, "Named")
	if strings.HasPrefix(string(comm), "compiler") != (named > 0) {
		t.Errorf("%d calls by a task named compiler*, and this one is called %s", named, comm)
	}
	if n, ok := counts.Process(pid); !ok || n < 20 || n%2 != 0 {
		t.Errorf("counts: %d, %v", n, ok)
	}
	if b, ok := seen.Process(pid); !ok || !b {
		t.Errorf("seen: %v, %v", b, ok)
	}
	same(t, "calls by a task whose parent is watched", get[uint64](v, "Parents"), 0)

	// Deleting in the kernel, and that the first value stays when a
	// second one is stored for the same task.
	rt.NewVar[uint32](v.data, v.offset["Forget"]).Store(1)
	syscall.Getppid()
	l.Close()
	if n, ok := counts.Process(pid); ok {
		t.Errorf("counts has %d after delete", n)
	}
	if _, ok := seen.Process(pid); ok {
		t.Errorf("seen has a value after delete")
	}
	again, _ := states.Process(pid)
	same(t, "First", again.First, s.First)

	// And from userland.
	fd, err := rt.PidFD(pid)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if err := states.Put(fd, state{Calls: 7}); err != nil {
		t.Fatal(err)
	}
	if got, _ := states.Get(fd); got.Calls != 7 {
		t.Errorf("after Put: %+v", got)
	}
	if err := states.Delete(fd); err != nil {
		t.Fatal(err)
	}
	if _, ok := states.Get(fd); ok {
		t.Error("a value after Delete")
	}
	if err := states.Delete(fd); err != nil {
		t.Errorf("deleting what is not there: %v", err)
	}
	// The cgroup of this process in the v2 hierarchy, which userland
	// names by its directory. Last, as the test stops here when there is
	// no such hierarchy.
	self, _ := os.ReadFile("/proc/self/cgroup")
	path := ""
	for line := range strings.SplitSeq(string(self), "\n") {
		if rest, ok := strings.CutPrefix(line, "0::"); ok {
			path = rest
		}
	}
	f, err := os.Open(filepath.Join(cgroup2(t), path))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	groups := rt.NewStorage[uint64](coll.Maps["groups"])
	if n, ok := groups.File(f); !ok || n < 10 {
		t.Errorf("groups: %d, %v for %s", n, ok, f.Name())
	}
}

// TestLSM attaches a program to the file_open security hook and has it
// refuse to open a file, by its result and by panicking.
func TestLSM(t *testing.T) {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		t.Skip("the kernel does not expose its type information")
	}
	r, err := compileOnce("../internal/tests/lsm")
	if err != nil {
		t.Fatal(err)
	}
	p := r.Progs[0]
	if p.Type != ebpf.LSM || p.AttachType != ebpf.AttachLSMMac || p.attachTo() != "file_open" {
		t.Errorf("program %s: type %v, attach type %v, to %q", p.Name, p.Type, p.AttachType, p.attachTo())
	}
	if m := r.Maps[0]; m.Type != ebpf.InodeStorage {
		t.Errorf("map %s has type %v", m.Name, m.Type)
	}
	// On a panic the hook says no: the last exit returns -EPERM.
	if n := len(p.Insns); n < 2 || p.Insns[n-2].Constant != -1 {
		t.Errorf("the panic exit is %v, want R0 = -1", p.Insns[max(0, n-2):])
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
		t.Skip("this kernel does not load lsm programs:", err)
	}
	defer coll.Close()

	v := newVars(t, r, coll)
	set := func(name string, x uint64) { rt.NewVar[uint64](v.data, v.offset[name]).Store(x) }
	rt.NewVar[uint32](v.data, v.offset["Target"]).Store(uint32(os.Getpid()))
	l, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs["Open"]})
	if err != nil {
		t.Skip("this kernel cannot attach lsm programs (is bpf in the lsm= list?):", err)
	}
	defer l.Close()

	name := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(name, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(name, &st); err != nil {
		t.Fatal(err)
	}
	open := func() error {
		fd, err := syscall.Open(name, syscall.O_RDONLY, 0)
		if err == nil {
			syscall.Close(fd)
		}
		return err
	}

	if err := open(); err != nil {
		t.Fatalf("open: %v", err)
	}
	if get[uint64](v, "Opens") == 0 {
		t.Fatal("the program never ran; is bpf in the kernel's lsm= list?")
	}
	same(t, "inode", get[uint64](v, "Ino"), st.Ino)

	set("Deny", st.Ino)
	if err := open(); err != syscall.EACCES {
		t.Errorf("open of the denied inode: %v, want EACCES", err)
	}
	same(t, "Denied", get[uint64](v, "Denied"), 1)
	set("Deny", 0)

	// The count is kept with the inode: two opens so far that got that
	// far, and this is the third.
	set("Limit", 2)
	if err := open(); err != syscall.EPERM {
		t.Errorf("third open with a limit of 2: %v, want EPERM", err)
	}
	set("Limit", 0)

	rt.NewVar[uint32](v.data, v.offset["Slot"]).Store(9)
	if err := open(); err != syscall.EPERM {
		t.Errorf("open while the program panics: %v, want EPERM", err)
	}
	rt.NewVar[uint32](v.data, v.offset["Slot"]).Store(0)
	if err := open(); err != nil {
		t.Errorf("open afterwards: %v", err)
	}
}

// TestLoops runs range loops in the kernel and as plain Go. They are
// compiled to the kernel's number iterator, so the verifier is done with a
// loop of a million rounds as fast as with one of ten.
func TestLoops(t *testing.T) {
	r, coll := load(t, "../internal/tests/loops")
	prog := coll.Programs["Run"]
	iterators := 0
	for _, rel := range r.Progs[0].Relos {
		if rel.Kfunc == "bpf_iter_num_new" {
			iterators++
		}
	}
	if iterators < 15 {
		t.Errorf("%d loops use the iterator, want most of the 20", iterators)
	}
	v := newVars(t, r, coll)
	many := rt.NewVar[uint64](v.data, v.offset["Many"])

	rng := rand.New(rand.NewSource(11))
	panics, results := 0, map[uint32]bool{}
	for i := range 2000 {
		pkt := make([]byte, 64)
		rng.Read(pkt)
		n := uint64(rng.Intn(2000))
		switch i % 50 {
		case 7:
			n = 1_000_000
		case 8:
			n = 8 << 20 // the most the kernel allows
		case 9:
			n = 8<<20 + 1 + uint64(rng.Intn(3))<<40 // too many: a panic
		}
		many.Store(n)
		loops.Many = n
		if n > 8<<20 {
			// Go would make the rounds. It still has to run, for what
			// the program does to its table before it gets there.
			loops.Many = 0
		}
		got, _, err := prog.Test(pkt)
		if err != nil {
			t.Fatal(err)
		}
		want := func() (ret uint32) {
			defer func() {
				if recover() != nil {
					ret = 0
				}
			}()
			return loops.Run(bpf.NewXDP(bytes.Clone(pkt)))
		}()
		if n > 8<<20 {
			want = 0
		}
		if got != want {
			t.Fatalf("packet %x, %d rounds: kernel returned %#x, Go %#x", pkt[:8], n, got, want)
		}
		if want == 0 {
			panics++
		}
		results[want] = true
	}
	if panics < 40 || panics > 1000 || len(results) < 900 {
		t.Errorf("%d panics and %d different results in 2000 runs", panics, len(results))
	}
}

// TestEach runs loops over maps in the kernel and as plain Go, on maps with
// the same entries, and compares what they return and what they leave in
// the maps.
func TestEach(t *testing.T) {
	r, coll := load(t, "../internal/tests/each")
	prog := coll.Programs["Run"]
	counts := rt.NewMap[uint32, uint64](coll.Maps["Counts"])
	stats := rt.NewMap[uint32, each.Stat](coll.Maps["Stats"])
	pairs := rt.NewMap[each.Pair, uint32](coll.Maps["Pairs"])
	slots := rt.NewMap[uint32, uint64](coll.Maps["Slots"])
	v := newVars(t, r, coll)

	rng := rand.New(rand.NewSource(13))
	panics, results := 0, map[uint32]bool{}
	for round := range 600 {
		// Now and then, other entries. Values of Counts are different
		// from each other: one of the loops looks for one.
		if round%20 == 0 {
			for k := range each.Counts {
				delete(each.Counts, k)
				counts.Delete(k)
			}
			for k := range each.Stats {
				delete(each.Stats, k)
				stats.Delete(k)
			}
			for k := range each.Pairs {
				delete(each.Pairs, k)
				pairs.Delete(k)
			}
			for i := range rng.Intn(24) {
				k, v := uint32(rng.Intn(24)), uint64(3*i+3*rng.Intn(2)*100)
				if round%40 == 0 {
					k &= 15 // nothing to panic about
				}
				each.Counts[k] = v
				must(t, counts.Put(k, v))
			}
			for range rng.Intn(20) {
				k, s := uint32(rng.Intn(16)), each.Stat{Hits: uint64(rng.Intn(1000))}
				each.Stats[k] = &s
				must(t, stats.Put(k, s))
				p, v := each.Pair{A: uint16(rng.Intn(300)), B: uint16(rng.Intn(9))}, rng.Uint32()
				each.Pairs[p] = v
				must(t, pairs.Put(p, v))
			}
			for i := range uint32(8) {
				v := uint64(rng.Intn(50))
				each.Slots[i] = v
				must(t, slots.Put(i, v))
			}
		}
		pkt := make([]byte, 64)
		rng.Read(pkt)
		got, _, err := prog.Test(pkt)
		if err != nil {
			t.Fatal(err)
		}
		want := func() (ret uint32) {
			defer func() {
				if recover() != nil {
					ret = 0
				}
			}()
			return each.Run(bpf.NewXDP(bytes.Clone(pkt)))
		}()
		if got != want {
			t.Fatalf("round %d, packet %x: kernel returned %#x, Go %#x, with Counts %v", round, pkt[:3], got, want, each.Counts)
		}
		if want == 0 {
			panics++
		}
		results[want] = true

		same(t, "deferred calls", get[uint64](v, "Noted"), each.Noted)

		// The maps after it: entries changed and deleted in the loop.
		n := 0
		for k, s := range stats.All() {
			n++
			if w := each.Stats[k]; w == nil || *w != s {
				t.Fatalf("round %d: Stats[%d] is %+v in the kernel and %+v in Go", round, k, s, w)
			}
		}
		if n != len(each.Stats) {
			t.Fatalf("round %d: %d entries in Stats in the kernel, %d in Go", round, n, len(each.Stats))
		}
	}
	if panics < 20 || panics > 400 || len(results) < 300 {
		t.Errorf("%d panics and %d different results in 600 runs", panics, len(results))
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// TestClosures runs function literals that use the variables around them,
// called and deferred, in the kernel and as plain Go.
func TestClosures(t *testing.T) {
	r, coll := load(t, "../internal/tests/closures")
	prog := coll.Programs["Run"]
	v := newVars(t, r, coll)
	counts := rt.NewMap[uint32, uint64](coll.Maps["Counts"])
	for k := range uint32(9) {
		closures.Counts[k] = uint64(k * 30)
		must(t, counts.Put(k, uint64(k*30)))
	}
	rng := rand.New(rand.NewSource(17))
	words := []string{"GET /", "bash", "ba", "", "POST", "GETX"}
	panics, results := 0, map[uint32]bool{}
	for i := range 3000 {
		pkt := make([]byte, 64)
		rng.Read(pkt[:8])
		copy(pkt[8:], words[rng.Intn(len(words))])
		if i%100 == 0 {
			pkt[2] = 200
		}
		got, _, err := prog.Test(pkt)
		if err != nil {
			t.Fatal(err)
		}
		want := func() (ret uint32) {
			defer func() {
				if recover() != nil {
					ret = 0
				}
			}()
			return closures.Run(bpf.NewXDP(bytes.Clone(pkt)))
		}()
		if got != want {
			t.Fatalf("packet %x: kernel returned %#x, Go %#x", pkt[:24], got, want)
		}
		if want == 0 {
			panics++
		} else if want&1 == 0 {
			t.Fatalf("packet %x: the deferred literal did not make %#x odd", pkt[:8], want)
		}
		results[want] = true
	}
	if panics < 50 || panics > 1500 || len(results) < 1000 {
		t.Errorf("%d panics and %d different results in 3000 runs", panics, len(results))
	}
	same(t, "deferred literals run", get[uint64](v, "Calls"), closures.Calls)
}

// TestGlobal runs //bpf:global functions in the kernel and as plain Go, and
// checks that the kernel took them as global functions.
func TestGlobal(t *testing.T) {
	r, coll := load(t, "../internal/tests/global")
	prog := coll.Programs["Run"]
	v := newVars(t, r, coll)
	stats := rt.NewMap[uint32, global.Stat](coll.Maps["Stats"])
	global.Stats = map[uint32]global.Stat{}

	globals := map[string]bool{}
	for _, f := range r.Progs[0].Funcs {
		if f.Global {
			globals[f.Name] = true
		}
	}
	for _, name := range []string{"triple", "account", "swap", "peek", "mix", "fill"} {
		if !globals[name] {
			t.Errorf("%s was not compiled as a global function", name)
		}
	}
	if globals["fold"] || globals["Run"] {
		t.Errorf("fold and Run are not global: %v", globals)
	}

	rng := rand.New(rand.NewSource(23))
	panics, results := 0, map[uint32]bool{}
	for range 3000 {
		pkt := make([]byte, 8+rng.Intn(120))
		rng.Read(pkt[:8])
		got, _, err := prog.Test(append(pkt, make([]byte, 14)...)[:max(len(pkt), 14)])
		if err != nil {
			t.Fatal(err)
		}
		want := func() (ret uint32) {
			defer func() {
				if recover() != nil {
					ret = 0
				}
			}()
			return uint32(global.Run(bpf.NewXDP(bytes.Clone(pkt))))
		}()
		if got != want {
			t.Fatalf("packet %x: kernel returned %#x, Go %#x", pkt[:8], got, want)
		}
		if want == 0 {
			panics++
		}
		results[want] = true
	}
	if panics < 100 || panics > 2500 || len(results) < 400 {
		t.Errorf("%d panics and %d different results in 3000 runs", panics, len(results))
	}
	same(t, "calls of peek", get[uint64](v, "Calls"), global.Calls)
	for k := range uint32(4) {
		got, _ := stats.Get(k)
		if want := global.Stats[k]; got != want {
			t.Errorf("Stats[%d] = %+v in the kernel, %+v in Go", k, got, want)
		}
	}
}

func TestQueuePushCopy(t *testing.T) {
	r, err := compileOnce("../internal/tests/moremaps")
	must(t, err)
	for _, p := range r.Progs {
		if p.Name != "Lifo" {
			continue
		}
		for i, ins := range p.Insns {
			if ins.OpCode != asm.Call.Op(asm.ImmSource) || ins.Constant != int64(asm.FnMapPushElem) {
				continue
			}
			if i < 5 {
				t.Fatal("missing copy before stack push")
			}
			// The value is stored to a slot of its own, and R2 points at
			// that slot. Where the value comes from, the frame or a
			// register that still has it, is up to the compiler.
			store, mov, add := p.Insns[i-5], p.Insns[i-4], p.Insns[i-3]
			if store.OpCode != asm.StoreMemOp(asm.DWord) || store.Dst != asm.R10 ||
				mov.OpCode != asm.Mov.Op(asm.RegSource) || mov.Dst != asm.R2 || mov.Src != asm.R10 ||
				add.OpCode != asm.Add.Op(asm.ImmSource) || add.Dst != asm.R2 ||
				int64(store.Offset) != add.Constant {
				t.Fatalf("stack push does not use a separate copy:\n%v", p.Insns)
			}
			return
		}
		t.Fatal("no stack push in Lifo")
	}
	t.Fatal("no Lifo program")
}

// TestMoreMaps runs queues, a bloom filter, maps of maps, tail calls and
// redirect maps in the kernel and as plain Go.
func TestMoreMaps(t *testing.T) {
	r, coll := load(t, "../internal/tests/moremaps")
	prog := coll.Programs["Run"]
	v := newVars(t, r, coll)

	// What userland sets up, on both sides.
	tenants := rt.NewMapOfMaps[uint32, moremaps.Flow, uint64](coll.Maps["Tenants"], nil)
	slots := rt.NewMapOfMaps[uint32, uint32, moremaps.Stat](coll.Maps["Slots"], nil)
	spec, err := r.CollectionSpec()
	must(t, err)
	tenants = rt.NewMapOfMaps[uint32, moremaps.Flow, uint64](coll.Maps["Tenants"], spec.Maps["Tenants"].InnerMap)
	slots = rt.NewMapOfMaps[uint32, uint32, moremaps.Stat](coll.Maps["Slots"], spec.Maps["Slots"].InnerMap)
	inner := map[uint32]*rt.Map[moremaps.Flow, uint64]{}
	for _, id := range []uint32{0, 2} {
		m, err := tenants.New(id, 64)
		must(t, err)
		inner[id] = m
		moremaps.Tenants[id] = map[moremaps.Flow]uint64{}
	}
	stats := map[uint32]*rt.Map[uint32, moremaps.Stat]{}
	for _, id := range []uint32{1, 3} {
		m, err := slots.New(id, 8)
		must(t, err)
		stats[id] = m
		moremaps.Slots[id] = map[uint32]*moremaps.Stat{}
	}
	ports := rt.NewMap[uint32, uint32](coll.Maps["Ports"])
	must(t, ports.Put(2, 1)) // the loopback interface
	must(t, ports.Put(6, 1))
	moremaps.Ports.Set(2, 1)
	moremaps.Ports.Set(6, 1)
	cpus := rt.NewMap[uint32, uint32](coll.Maps["CPUs"])
	must(t, cpus.Put(0, 64))
	moremaps.CPUs.Set(0, 64)

	stages := rt.NewProgArray(coll.Maps["Stages"])
	rng := rand.New(rand.NewSource(29))
	results := map[uint32]int{}
	for i := range 6000 {
		switch i {
		case 2000: // a program put in from userland, and one taken out
			must(t, stages.Set(3, coll.Programs["Even"]))
			moremaps.Stages[3] = moremaps.Even
		case 4000:
			must(t, stages.Clear(1))
			moremaps.Stages[1] = nil
		}
		pkt := make([]byte, 16+rng.Intn(40))
		rng.Read(pkt[:6])
		got, _, err := prog.Test(pkt)
		if err != nil {
			t.Fatal(err)
		}
		want := func() (ret uint32) {
			defer func() {
				if recover() != nil {
					ret = 0
				}
			}()
			return moremaps.Run(bpf.NewXDP(bytes.Clone(pkt)))
		}()
		if got != want {
			t.Fatalf("run %d, packet %x: kernel returned %d, Go %d", i, pkt[:6], got, want)
		}
		results[want]++
	}
	// Every branch was taken, the panic of an empty slot included.
	for _, want := range []uint32{0, 1, 2, 3, 4, 5, 8, 9, 11, 12, 13, 19, 20, 21, bpf.XDPRedirect} {
		if results[want] == 0 {
			t.Errorf("no run returned %d", want)
		}
	}
	if len(results) < 300 {
		t.Errorf("only %d different results", len(results))
	}
	same(t, "jobs dropped", get[uint64](v, "Dropped"), moremaps.Dropped)
	same(t, "handed over", get[uint64](v, "Handed"), moremaps.Handed)

	// The same contents on both sides, seen from userland.
	for id, m := range inner {
		n := 0
		for f, c := range m.All() {
			n++
			if moremaps.Tenants[id][f] != c {
				t.Errorf("Tenants[%d][%v] = %d in the kernel, %d in Go", id, f, c, moremaps.Tenants[id][f])
			}
		}
		if n != len(moremaps.Tenants[id]) || n == 0 {
			t.Errorf("Tenants[%d] has %d entries in the kernel, %d in Go", id, n, len(moremaps.Tenants[id]))
		}
		if again, ok := tenants.Get(id); !ok {
			t.Errorf("Tenants[%d] is not there from userland", id)
		} else {
			again.Raw().Close()
		}
	}
	for id, m := range stats {
		for k, st := range m.All() {
			if w := moremaps.Slots[id][k]; w == nil || *w != st {
				t.Errorf("Slots[%d][%d] = %+v in the kernel, %+v in Go", id, k, st, w)
			}
		}
	}
	jobs := rt.NewQueue[moremaps.Job](coll.Maps["Jobs"])
	for {
		j, ok := jobs.Pop()
		var w moremaps.Job
		wok := false
		select {
		case w = <-moremaps.Jobs:
			wok = true
		default:
		}
		if ok != wok || j != w {
			t.Fatalf("the queue holds %+v (%v) in the kernel, %+v (%v) in Go", j, ok, w, wok)
		}
		if !ok {
			break
		}
	}
	must(t, jobs.Push(moremaps.Job{ID: 7}))
	if j, ok := jobs.Peek(); !ok || j.ID != 7 {
		t.Errorf("Peek after Push: %+v, %v", j, ok)
	}
	// The stack: 5 did not fit, then 4, 3 and 2 come out; 1 is left.
	got, _, err := coll.Programs["Lifo"].Test(make([]byte, 16))
	must(t, err)
	same(t, "what the stack gave back", got, uint32(5432))
	pile := rt.NewQueue[uint32](coll.Maps["Pile"])
	if x, ok := pile.Pop(); !ok || x != 1 {
		t.Errorf("left on the stack: %d, %v", x, ok)
	}
	if _, ok := pile.Pop(); ok {
		t.Errorf("the stack is not empty")
	}
	seen := rt.NewBloom[moremaps.Flow](coll.Maps["Seen"])
	for f := range moremaps.Seen {
		if !seen.Has(f) {
			t.Errorf("%v is in the set in Go and not in the kernel", f)
		}
	}
	must(t, seen.Add(moremaps.Flow{Src: 99, Dst: 99}))
	if !seen.Has(moremaps.Flow{Src: 99, Dst: 99}) || seen.Has(moremaps.Flow{Src: 98, Dst: 99}) {
		t.Errorf("the set from userland: added value missing, or one that was never added found")
	}
}

// TestSocketFilter puts a filter on a UDP socket and checks what still
// arrives, against the same function run as plain Go.
func TestSocketFilter(t *testing.T) {
	r, coll := load(t, "../internal/tests/progs")
	v := newVars(t, r, coll)
	recv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(t, err)
	defer recv.Close()
	must(t, rt.AttachSocket(coll.Programs["Filter"], recv))
	send, err := net.DialUDP("udp4", nil, recv.LocalAddr().(*net.UDPAddr))
	must(t, err)
	defer send.Close()

	var want []string
	for _, msg := range []string{"0 kept", "1 dropped", "2ttttttt cut short", "3t", "4", "", "6 kept as well", "\x08"} {
		_, err := send.Write([]byte(msg))
		must(t, err)
		// What plain Go makes of it: the filter sees the UDP header first.
		keep := progs.Filter(bpf.NewSKB(append(make([]byte, 8), msg...)))
		if keep > 8 {
			want = append(want, msg[:min(len(msg), keep-8)])
		}
	}
	var got []string
	buf := make([]byte, 100)
	for range want {
		recv.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := recv.Read(buf)
		if err != nil {
			break
		}
		got = append(got, string(buf[:n]))
	}
	recv.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, err := recv.Read(buf); err == nil {
		got = append(got, "and then: "+string(buf[:n]))
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the socket received %q, want %q", got, want)
	}
	same(t, "kept", get[uint64](v, "Kept"), progs.Kept)
	same(t, "cut", get[uint64](v, "Cut"), progs.Cut)
	same(t, "too short to look at", get[uint64](v, "Short"), progs.Short)
	if progs.Kept != 2 || progs.Cut != 1 || progs.Short != 3 {
		t.Errorf("plain Go kept %d, cut %d and found %d too short", progs.Kept, progs.Cut, progs.Short)
	}
}

// TestSockOps attaches a sockops program to the root cgroup and checks that
// it sees both ends of a TCP connection of this process open and close.
func TestSockOps(t *testing.T) {
	r, coll := load(t, "../internal/tests/progs")
	v := newVars(t, r, coll)
	l, err := link.AttachCgroup(link.CgroupOptions{Path: cgroup2(t), Program: coll.Programs["Conns"], Attach: ebpf.AttachCGroupSockOps})
	if err != nil {
		t.Skip("the program loads, but cannot be attached to the cgroup:", err)
	}
	defer l.Close()

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	defer ln.Close()
	done := make(chan net.Conn)
	go func() {
		c, _ := ln.Accept()
		done <- c
	}()
	c, err := net.Dial("tcp4", ln.Addr().String())
	must(t, err)
	server := <-done
	lport := uint32(c.LocalAddr().(*net.TCPAddr).Port)
	sport := uint32(ln.Addr().(*net.TCPAddr).Port)
	c.Close()
	server.Close()
	time.Sleep(200 * time.Millisecond)

	opened := rt.NewMap[progs.Conn, uint32](coll.Maps["Opened"])
	closed := rt.NewMap[progs.Conn, uint32](coll.Maps["Closed"])
	if op, ok := opened.Get(progs.Conn{Local: lport, Remote: sport}); !ok || op != bpf.SockOpsActiveEstablished {
		t.Errorf("the client end %d -> %d: event %d, %v", lport, sport, op, ok)
	}
	if op, ok := opened.Get(progs.Conn{Local: sport, Remote: lport}); !ok || op != bpf.SockOpsPassiveEstablished {
		t.Errorf("the server end %d <- %d: event %d, %v", sport, lport, op, ok)
	}
	for _, end := range []progs.Conn{{Local: lport, Remote: sport}, {Local: sport, Remote: lport}} {
		if _, ok := closed.Get(end); !ok {
			t.Errorf("no close seen for %+v: the state callback was not turned on", end)
		}
	}
	if get[uint64](v, "Asked") == 0 {
		t.Errorf("never asked for an initial receive window")
	}
}

// TestIter reads from iterator programs: records, text, and a sleepable one
// that reads the memory of this process.
func TestIter(t *testing.T) {
	r, coll := load(t, "../internal/tests/progs")
	v := newVars(t, r, coll)

	rd, err := rt.OpenIter(coll.Programs["Tasks"])
	if err != nil {
		t.Skip("the program loads, but cannot be run:", err)
	}
	var rerr error
	n, me := 0, false
	for task := range rt.Records[progs.Task](rd, &rerr) {
		n++
		if int(task.Tgid) == os.Getpid() {
			me = true
			if comm := string(bytes.TrimRight(task.Comm[:], "\x00")); !strings.HasPrefix(filepath.Base(os.Args[0]), comm) {
				t.Errorf("this process is called %q there, and %q here", comm, filepath.Base(os.Args[0]))
			}
		}
	}
	rd.Close()
	if rerr != nil || !me || n < 2 {
		t.Errorf("%d tasks, this process among them: %v, error: %v", n, me, rerr)
	}

	rd, err = rt.OpenIter(coll.Programs["List"])
	must(t, err)
	text, err := io.ReadAll(rd)
	rd.Close()
	must(t, err)
	lines := strings.Split(string(text), "\n")
	if lines[0] != "    TGID      PID COMM" || len(lines) < n {
		t.Errorf("%d lines of text for %d tasks, starting with %q", len(lines), n, lines[0])
	}
	if want := fmt.Sprintf("%8d %8d ", os.Getpid(), os.Getpid()); !strings.Contains(string(text), "\n"+want) {
		t.Errorf("no line %q in:\n%s", want, text)
	}

	// The sleepable one copies a word out of this process.
	secret := new(uint64)
	*secret = 0x1122334455667788
	rt.NewVar[uint64](v.data, v.offset["Where"]).Store(uint64(uintptr(unsafe.Pointer(secret))))
	for _, p := range r.Progs {
		if p.Name == "Peek" && !p.Sleepable {
			t.Errorf("Peek is not marked sleepable")
		}
	}
	rd, err = rt.OpenIter(coll.Programs["Peek"])
	must(t, err)
	var words []uint64
	for w := range rt.Records[uint64](rd, &rerr) {
		words = append(words, w)
	}
	rd.Close()
	runtime.KeepAlive(secret)
	if rerr != nil || len(words) != 1 || words[0] != *secret {
		t.Errorf("read %#x from this process, want %#x (error: %v)", words, *secret, rerr)
	}
}

// tcpListen listens on a free port of the loopback interface with plain
// TCP. Go's listeners speak multipath TCP by default, and such a socket
// cannot be in a map of sockets.
func tcpListen(t *testing.T) *net.TCPListener {
	t.Helper()
	var lc net.ListenConfig
	lc.SetMultipathTCP(false)
	ln, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	must(t, err)
	return ln.(*net.TCPListener)
}

// TestSkLookup has an sk_lookup program hand connections to a port nobody
// listens on to a listener out of a map of sockets.
func TestSkLookup(t *testing.T) {
	r, coll := load(t, "../internal/tests/socks")
	v := newVars(t, r, coll)
	ln := tcpListen(t)
	defer ln.Close()
	// A port that is free: bind one and close it again.
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	door := probe.Addr().(*net.TCPAddr).Port
	probe.Close()
	rt.NewVar[uint32](v.data, v.offset["Door"]).Store(uint32(door))

	l, err := rt.AttachNetNS(coll.Programs["Steer"])
	if err != nil {
		t.Skip("the program loads, but cannot be attached to the network namespace:", err)
	}
	defer l.Close()

	dial := func() error {
		c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", door), time.Second)
		if err != nil {
			return err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hello" {
			return fmt.Errorf("read %q: %v", buf, err)
		}
		return nil
	}
	if err := dial(); err == nil {
		t.Fatal("connected to a port nobody listens on, with no listener in the map")
	}
	same(t, "lookups with nothing in the map", get[uint64](v, "None"), uint64(1))

	listeners := rt.NewSockMap[uint32](coll.Maps["Listeners"])
	must(t, listeners.Put(0, ln))
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("hello"))
			c.Close()
		}
	}()
	if err := dial(); err != nil {
		t.Errorf("the connection to port %d was not handed to the listener on %s: %v", door, ln.Addr(), err)
	}
	same(t, "connections steered", get[uint64](v, "Steered"), uint64(1))
	must(t, listeners.Delete(0))
	if err := dial(); err == nil {
		t.Error("still connected after the listener was taken out of the map")
	}
}

// TestSkMsg collects connections in a map of sockets from a sockops
// program and has an sk_msg program judge what they send.
func TestSkMsg(t *testing.T) {
	r, coll := load(t, "../internal/tests/socks")
	v := newVars(t, r, coll)
	ln := tcpListen(t)
	defer ln.Close()
	sport := uint32(ln.Addr().(*net.TCPAddr).Port)
	rt.NewVar[uint32](v.data, v.offset["Watch"]).Store(sport)

	cg, err := link.AttachCgroup(link.CgroupOptions{Path: cgroup2(t), Program: coll.Programs["Track"], Attach: ebpf.AttachCGroupSockOps})
	if err != nil {
		t.Skip("the programs load, but the sockops program cannot be attached to the cgroup:", err)
	}
	defer cg.Close()
	at, err := rt.AttachSockMap(coll.Programs["Msg"], coll.Maps["Conns"], ebpf.AttachSkMsgVerdict)
	if err != nil {
		t.Skip("the programs load, but the sk_msg program cannot be attached to the map:", err)
	}
	defer at.Close()

	pair := func() (client, server net.Conn) {
		done := make(chan net.Conn)
		go func() {
			c, _ := ln.Accept()
			done <- c
		}()
		client, err := net.Dial("tcp4", ln.Addr().String())
		must(t, err)
		server = <-done
		t.Cleanup(func() { client.Close(); server.Close() })
		return client, server
	}
	c1, s1 := pair()
	_, s2 := pair()
	read := func(c net.Conn) string {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 64)
		n, err := c.Read(buf)
		if err != nil {
			return "error: " + err.Error()
		}
		return string(buf[:n])
	}

	// Passed on as usual.
	_, err = c1.Write([]byte("plain"))
	must(t, err)
	same(t, "what the server read", read(s1), "plain")
	// Redirected: it turns up at the other connection's server end.
	to := socks.Conn{Local: sport, Remote: uint32(s2.RemoteAddr().(*net.TCPAddr).Port)}
	rt.NewVar[socks.Conn](v.data, v.offset["To"]).Store(to)
	_, err = c1.Write([]byte("redirected"))
	must(t, err)
	same(t, "what the other server read", read(s2), "redirected")
	_, err = c1.Write([]byte("last"))
	must(t, err)
	same(t, "what the server read then", read(s1), "last")
	// Refused: the write fails. The kernel then goes on refusing what
	// this socket sends without asking the program again, so this comes
	// last.
	if _, err := c1.Write([]byte("x marks it")); !errors.Is(err, syscall.EACCES) {
		t.Errorf("the write of a message the program drops: %v", err)
	}

	same(t, "messages dropped", get[uint64](v, "Dropped"), uint64(1))
	same(t, "messages moved", get[uint64](v, "Moved"), uint64(1))
	same(t, "bytes seen", get[uint64](v, "Bytes"), uint64(len("plain")+len("x marks it")+len("redirected")+len("last")))
}

// TestELF writes every test package and example as an object file, loads
// that with cilium/ebpf's reader of such files, and runs the XDP programs
// called Run on the same packets both ways: from the object file, and
// directly.
func TestELF(t *testing.T) {
	kernel, _ := btf.LoadKernelSpec()
	dirs, err := filepath.Glob("../internal/tests/*")
	must(t, err)
	examples, err := filepath.Glob("../examples/*")
	must(t, err)
	ran := 0
	for _, dir := range append(dirs, examples...) {
		name := filepath.Base(dir)
		switch name {
		case "bad", "reject": // do not compile, or are meant not to load
			continue
		}
		t.Run(name, func(t *testing.T) {
			var r *Result
			var direct *ebpf.Collection
			if name == "fentry" || name == "lsm" {
				// Kinds of program that not every machine lets a test
				// load: the object file is still made and read.
				var err error
				r, err = compileOnce(dir)
				must(t, err)
				direct = &ebpf.Collection{}
			} else {
				r, direct = load(t, dir)
			}
			// With the kernel's type information to go by, and with
			// only the Go declarations.
			for _, spec := range []*btf.Spec{kernel, nil} {
				obj, err := r.ELF(spec)
				must(t, err)
				cs, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(obj))
				if err != nil {
					t.Fatalf("reading the object file: %v", err)
				}
				if len(cs.Programs) != len(r.Progs) {
					t.Fatalf("%d programs in the object file, %d in the package", len(cs.Programs), len(r.Progs))
				}
				for _, m := range r.Maps {
					got := cs.Maps[m.Name]
					if got == nil {
						t.Fatalf("map %s is not in the object file", m.Name)
					}
					size := m.ValueSize
					if m.Type == ebpf.RingBuf {
						size = 0
					}
					if got.Type != m.Type || got.KeySize != m.KeySize || got.ValueSize != size || got.MaxEntries != m.MaxEntries || got.Flags != m.Flags {
						t.Errorf("map %s: %v key %d value %d max %d flags %d in the object file, want %v %d %d %d %d",
							m.Name, got.Type, got.KeySize, got.ValueSize, got.MaxEntries, got.Flags, m.Type, m.KeySize, size, m.MaxEntries, m.Flags)
					}
				}
				coll, err := ebpf.NewCollection(cs)
				if err != nil {
					if errors.Is(err, syscall.EPERM) && (name == "fentry" || name == "lsm") {
						t.Skip("the object file is fine, but this kind of program cannot be loaded here:", err)
					}
					t.Fatalf("loading the object file: %+v", err)
				}
				defer coll.Close()
				if name == "progs" {
					// Fields of a kernel struct, placed by the loader
					// from what the object file says about them: this
					// process is among the tasks, under its own name.
					rd, err := rt.OpenIter(coll.Programs["Tasks"])
					must(t, err)
					me := false
					for task := range rt.Records[progs.Task](rd, &err) {
						if int(task.Tgid) == os.Getpid() && int(task.Pid) == os.Getpid() {
							me = strings.HasPrefix(filepath.Base(os.Args[0]), string(bytes.TrimRight(task.Comm[:], "\x00")))
						}
					}
					rd.Close()
					if err != nil || !me {
						t.Errorf("this process was not found among the tasks (error: %v)", err)
					}
				}
				a, b := direct.Programs["Run"], coll.Programs["Run"]
				if a == nil || a.Type() != ebpf.XDP {
					continue
				}
				rng := rand.New(rand.NewSource(31))
				for i := range 500 {
					pkt := make([]byte, 14+rng.Intn(120))
					rng.Read(pkt)
					want, _, err := a.Test(pkt)
					must(t, err)
					got, _, err := b.Test(pkt)
					must(t, err)
					if got != want {
						t.Fatalf("packet %d: %d from the object file, %d directly", i, got, want)
					}
				}
				ran++
				direct.Close()
				_, direct = load(t, dir) // a clean slate for the second round
			}
		})
	}
	if ran < 20 && !strings.Contains(flag.Lookup("test.run").Value.String(), "/") {
		t.Errorf("only %d programs were run both ways", ran)
	}
}

// TestStdlibDocumented checks that the manual and the website name every
// function of the standard library that the compiler has, so that their
// lists cannot fall behind. A function that comes in several widths
// (bits.OnesCount32, atomic.AddUint64) may be listed without the width.
func TestStdlibDocumented(t *testing.T) {
	manual, err := os.ReadFile("../docs/manual.md")
	must(t, err)
	from := bytes.Index(manual, []byte("### The standard library"))
	to := bytes.Index(manual, []byte("### Directives"))
	if from < 0 || to < from {
		t.Fatal("the manual has no section on the standard library")
	}
	site, err := os.ReadFile("../docs/index.html")
	must(t, err)
	from2 := bytes.Index(site, []byte(`<h2 id="std">`))
	if from2 < 0 {
		t.Fatal("the website has no section on the standard library")
	}
	lists := map[string]string{"manual": string(manual[from:to]), "website": string(site[from2:])}

	width := strings.NewReplacer("Uintptr", "", "Uint", "", "Int", "")
	n := 0
	for key := range intrinsics {
		if strings.Contains(key, BPFPkg) {
			continue
		}
		n++
		var want [][]string // of each list, one of the names must be there
		switch {
		case strings.HasPrefix(key, "(*"): // (*sync/atomic.Uint64).Add
			typ, method, _ := strings.Cut(strings.TrimPrefix(key, "(*"), ").")
			want = [][]string{{path.Base(typ)}, {method}}
		case strings.HasPrefix(key, "("): // (encoding/binary.bigEndian).Uint16
			typ, method, _ := strings.Cut(strings.TrimPrefix(key, "("), ").")
			pkg, name, _ := strings.Cut(path.Base(typ), ".")
			want = [][]string{{pkg + "." + strings.ToUpper(name[:1]) + name[1:] + "." + method}}
		default: // strings.HasPrefix, math/rand/v2.Uint32, sync/atomic.AddUint64
			pkg, fn, _ := strings.Cut(path.Base(key), ".")
			if len(pkg) > 1 && pkg[0] == 'v' && pkg[1] >= '0' && pkg[1] <= '9' { // rand/v2
				pkg = path.Base(path.Dir(key))
			}
			short := strings.TrimRight(fn, "0123456789")
			if pkg == "atomic" {
				short = width.Replace(short)
			}
			want = [][]string{{pkg + "." + fn, pkg + "." + short}}
		}
		for where, list := range lists {
			quote := "`"
			if where == "website" {
				quote = "" // <code>…</code> there
			}
			for _, names := range want {
				found := false
				for _, name := range names {
					found = found || strings.Contains(list, quote+name+quote) && (quote != "" || strings.Contains(list, ">"+name+"<"))
				}
				if !found {
					t.Errorf("the compiler has %s, but the %s's list of the standard library does not mention %s", key, where, names[0])
				}
			}
		}
	}
	if n < 100 {
		t.Errorf("only %d functions of the standard library found in the compiler", n)
	}

	// The functions that are compiled from the standard library's own
	// source.
	for path, names := range stdSource {
		pkg := path[strings.LastIndex(path, "/")+1:]
		for _, name := range names {
			if !strings.Contains(lists["manual"], "`"+pkg+"."+name+"`") || !strings.Contains(lists["website"], ">"+pkg+"."+name+"<") {
				t.Errorf("%s.%s is compiled from its source, but the lists of the standard library do not both mention it", pkg, name)
			}
		}
	}

	// And the packages that are written again under klib/: what is
	// exported there is what works.
	for _, pkg := range []string{"utf8", "netip"} {
		parsed, err := parser.ParseDir(token.NewFileSet(), "../klib/"+pkg, func(fi os.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, 0)
		must(t, err)
		m := 0
		for _, file := range parsed[pkg].Files {
			for _, d := range file.Decls {
				fn, ok := d.(*ast.FuncDecl)
				if !ok || !fn.Name.IsExported() {
					continue
				}
				m++
				want := []string{pkg + "." + fn.Name.Name}
				if fn.Recv != nil {
					want = []string{pkg + "." + fmt.Sprint(fn.Recv.List[0].Type), fn.Name.Name}
				}
				for where, list := range lists {
					for _, name := range want {
						if where == "manual" && !strings.Contains(list, "`"+name+"`") || where == "website" && !strings.Contains(list, ">"+name+"<") {
							t.Errorf("klib/%s has %s, but the %s's list of the standard library does not mention %s", pkg, strings.Join(want, "."), where, name)
						}
					}
				}
			}
		}
		if m < 4 {
			t.Errorf("only %d functions found in klib/%s", m, pkg)
		}
	}
}
