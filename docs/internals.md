# Internals

How does the compiler work? For how to _use_ it, see [manual.md](manual.md).

## The pipeline

```
probe.go (//go:build bpf)
   │  go/packages, loaded with -tags=bpf
   ▼
type-checked package
   │  golang.org/x/tools/go/ssa
   ▼
SSA form                         one ssa.Function per Go function
   │  compiler/gen.go
   ▼
asm.Instructions (cilium/ebpf)   one stream per //bpf: program
   │  compiler/emit.go
   ▼
zbpf.go (//go:build !bpf)        instruction literals, Load(), Attach methods
```

There is no C, clang or LLVM step, and no ELF file (`gobpf -elf` generates it though). The generated Go file holds
the instructions as Go literals and hands them to _cilium/ebpf_, which is loaded into the kernel.

The compiler does very little analysis of its own. Go's SSA package has already turned the source into simple
instructions (`t5 = t4 + 1`), and the code generator walks them one by one and emits a few BPF instructions
for each. There is little optimisations. Most of the code is about producing something the kernel verifier accepts.

## Where things are

| File                     | What it does                                                                                                                                                       |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `cmd/go2bpf/main.go`     | The command: calls `compiler.Compile`, then `Generate`. `-dump` prints the assembly.                                                                               |
| `compiler/compiler.go`   | `Compile`: loads the package, reads the `//bpf:` directives, collects maps and kernel types, lays out package-level variables, drives code generation per program. |
| `compiler/gen.go`        | The code generator: one `fgen` per function. Most of the compiler lives here.                                                                                      |
| `compiler/regalloc.go`   | Decides which values live in registers R6–R9.                                                                                                                      |
| `compiler/slices.go`     | Slices: working out which kind each one is, and the code for cutting, indexing and copying them.                                                                   |
| `compiler/strings.go`    | Strings: constants, comparison, searching. The rest of a string is a slice.                                                                                        |
| `compiler/strfuncs.go`   | More of `strings` and `bytes`: searching, ordering, trimming, cutting.                                                                                             |
| `compiler/strmore.go`    | The rest of them: the last place, counting, sets of characters.                                                                                                    |
| `compiler/slicefuncs.go` | Package `slices`: searching, comparing, turning round, smallest and largest.                                                                                       |
| `compiler/mutex.go`      | `sync.Mutex` in a map value: the kernel's spin lock, and what may happen under it.                                                                                 |
| `compiler/strconv.go`    | Package `strconv`, and `errors.New`.                                                                                                                               |
| `compiler/ifaces.go`     | Interfaces as a tag and a value, method calls and type switches as comparisons of the tag; the numbers of errors.                                                  |
| `compiler/std.go`        | Packages of the standard library that are compiled from `klib/` instead.                                                                                           |
| `compiler/strrange.go`   | A range over a string: the call of `klib/lang` every round, and its iterator.                                                                                      |
| `compiler/recover.go`    | `recover`: the panic state of a function, and the way back from a panic.                                                                                           |
| `compiler/timer.go`      | `time.AfterFunc`: the kernel's timers, in a map the compiler makes.                                                                                                |
| `compiler/bits.go`       | `math/bits`: counting bits, rotating, adding with a carry.                                                                                                         |
| `compiler/kernel.go`     | `go2bpf -kernel`: Go declarations of kernel structs, from the kernel's BTF.                                                                                        |
| `compiler/storage.go`    | Maps keyed by a kernel object: the storage helpers, and BTF from `go/types`.                                                                                       |
| `compiler/closures.go`   | Function literals that use the variables around them.                                                                                                              |
| `compiler/funcvals.go`   | Functions passed to functions: one copy of the callee per function it is given.                                                                                    |
| `compiler/global.go`     | `//bpf:global` functions, which the kernel verifies on their own.                                                                                                  |
| `compiler/maptypes.go`   | Queues and stacks, bloom filters, maps of maps, redirect maps.                                                                                                     |
| `compiler/tailcall.go`   | Arrays of programs and the tail calls into them.                                                                                                                   |
| `compiler/peephole.go`   | Removing loads from the frame of values a register still holds.                                                                                                    |
| `compiler/copies.go`     | Removing moves between registers.                                                                                                                                  |
| `compiler/elf.go`        | Writing the package as an ELF object file for other loaders.                                                                                                       |
| `compiler/elfcore.go`    | What that file says about kernel structs and kernel functions.                                                                                                     |
| `compiler/progs.go`      | Helpers of one kind of program: socket filters, sockops, iterators, sleepable programs.                                                                            |
| `compiler/each.go`       | `range` over a map: the body as a function the kernel calls for every entry.                                                                                       |
| `compiler/cmp.go`        | Package `cmp`, and the builtin `clear` on slices and maps.                                                                                                         |
| `compiler/iter.go`       | Range loops as the kernel's number iterator.                                                                                                                       |
| `compiler/defer.go`      | `defer`: flags and saved arguments per statement, and the exit that runs what is due.                                                                              |
| `compiler/calls.go`      | Calls: builtins, the `intrinsics` table (helpers, `math/bits`, `sync/atomic`, …) and calls to other functions of the package.                                      |
| `compiler/printf.go`     | `bpf.Printf` and `println`.                                                                                                                                        |
| `compiler/emit.go`       | `Generate`: writes `zbpf.go`.                                                                                                                                      |
| `./`                     | What kernel-side code imports: context types, helper stubs, constants. The functions have ordinary Go bodies so the same code also runs natively in tests.         |
| `rt/`                    | What the generated file imports at run time ("runtime"): typed map and channel wrappers, package-variable access, kernel struct relocation, line info.             |
| `packet.go`              | `bpf.Packet` and its methods: the one file of package `bpf` that is compiled, kernel-side code in Go.                                                              |
| `klib/`                  | `utf8` and `netip`: standard packages written again in Go that compiles to BPF; `lang`: what the compiler calls itself. Nobody imports them.                                             |
| `internal/tests/`        | One small package per feature, compiled and run by `compiler/compiler_test.go`.                                                                                    |

## Example

This counts packets in the network layer.

```go
var counts = make(map[uint8]uint64, 256)

//bpf:xdp
func Count(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	proto := pkt[23]
	counts[proto]++
	return bpf.XDPPass
}
```

The SSA for it:

```
t0 = (*bpf.XDP).Packet(ctx)        []byte
t1 = &t0[23:int]                   *byte
t2 = *t1                           byte
t3 = *counts                       map[uint8]uint64
t4 = t3[t2]                        uint64
t5 = t4 + 1:uint64                 uint64
t3[t2] = t5
return 2:uint32
```

And what `go2bpf -dump` prints, with the SSA instruction each part came from:

```
Count:
   0: MovReg r9, r1                  ctx is kept in r9
                                   t0 = ctx.Packet()
   1: LdXMemW r2, [r9+0]             ctx.data
   2: LdXMemW r3, [r9+4]             ctx.data_end
   3: StXMemDW [fp-24], r2           a packet slice is three stack words:
   4: StXMemDW [fp-16], r3           pointer, end,
   5: SubReg r3, r2
   6: StXMemDW [fp-8], r3            and length
                                   t1 = &t0[23]: emits nothing
                                   t2 = *t1
   7: LdXMemDW r0, [fp-24]           the address is computed here, at its use
   8: MovReg r4, r0
   9: AddImm r4, 24
  10: LdXMemDW r5, [fp-16]
  11: JGTReg r4, r5 <Count.panic>    Go's bounds check = the packet check
  12: LdXMemB r1, [r0+23]
  13: StXMemDW [fp-32], r1           t2 is a map key, so it lives in memory
                                   t3 = *counts: emits nothing
                                   t4 = t3[t2]
  14: MovReg r2, fp
  15: AddImm r2, -32                 pointer to the key
  16: LoadMapPtr r1, <counts>
  18: Call FnMapLookupElem
  19: MovImm r9, 0                   t4 gets r9: ctx is dead by now
  20: JEqImm r0, 0 <Count.L1>        a missing key reads as zero, as in Go
  21: LdXMemDW r9, [r0+0]
Count.L1:
                                   t5 = t4 + 1
  22: MovReg r0, r9
  23: AddImm r0, 1
  24: StXMemDW [fp-40], r0           t5 is a map value: memory again
                                   t3[t2] = t5
  25: MovReg r2, fp
  26: AddImm r2, -32
  27: MovReg r3, fp
  28: AddImm r3, -40
  29: LoadMapPtr r1, <counts>
  31: MovImm r4, 0
  32: Call FnMapUpdateElem
                                   return 2
  33: MovImm r0, 2
  34: Exit
Count.panic:
  35: MovImm r0, 0                   where Go would panic: return 0
  36: Exit
```

Everything below explains why the output looks like this.

## Where values live

Every SSA value has a _kind_ (`kindOf`), and the kind decides its storage:

| Kind      | Go types                  | Storage                                                                |
| --------- | ------------------------- | ---------------------------------------------------------------------- |
| `kScalar` | integers, bools, pointers | a register R6–R9 if the allocator finds one, else an 8-byte stack slot |
| `kSlice`  | slices                    | three stack words; see "Slices" below                                  |
| `kAgg`    | structs, arrays           | the stack, in Go's memory layout                                       |
| `kTuple`  | multiple results, `v, ok` | the stack, component after component                                   |
| `kHandle` | maps, channels            | nothing: they are names for kernel objects                             |
| `kBad`    | everything else           | a compile error, worded by `why`                                       |

Scalars are always held as full 64-bit values, already sign- or zero-extended to their Go type. `norm`
re-establishes that after any operation that could overflow the type, which is how `uint8(200) + uint8(100)`
comes out as 44.

### Registers

| Registers  | Use                                                                                |
| ---------- | ---------------------------------------------------------------------------------- |
| R6–R9      | homes of SSA values; they survive helper and function calls                        |
| R1–R3      | operands and call arguments                                                        |
| R0, R4, R5 | address computation; R0 is also the call result, R5 the temporary of memory copies |
| R10        | the frame pointer (read-only in BPF)                                               |

The four functions that move scalars around are used everywhere:

- `use(v, scratch)` returns a register holding `v`: its home if it has one, otherwise it loads `v` into `scratch`.
- `reg(v, r)` forces `v` into register `r`.
- `out(v, scratch)` returns the register to compute `v` in.
- `set(v, r)` makes `r` the value of `v`: a move to its home, or a store to its slot.

For memory, `mem(v)` returns a base register and offset where the in-memory form of `v` can be read, and
`ptrTo(v, r)` puts that address in `r`. Map keys and values go through these.

### The register allocator

`regalloc.go` is a plain linear scan. Each scalar gets one live interval over the instructions in layout
order; intervals are sorted by start and handed the four registers; when none is free, the interval that ends
last goes to the stack.

Positions are doubled: instruction `p` reads at `2p` and writes at `2p+1`. That lets a result take over the
register of an operand that dies in the same instruction, as `t4` takes over `ctx`'s `r9` above.

Values that must be addressable are excluded up front (`inMem`): map keys, map values, channel elements, and
results a callee writes through a pointer.

### The stack

BPF allows 512 bytes (7.4 ups this to 2K) of stack per function. `alloc` hands out frame space and reports an error when the
function goes over. Two things keep usage down:

- `planReuse` works out the last instruction at which each value on the stack can still be needed: its last
  use, or the end of a loop it lives through. `release` gives its space back after that instruction, and
  `alloc` hands it to a later value, splitting and joining free space as needed. Code is generated in the
  order the blocks are laid out, so "later" is simply later in that order. Memory whose address is kept
  somewhere (passed to a function, sliced) is never reused.
- `temp` reserves space until the end of the current instruction only.
- `*p = T{}` stores zeros in place; it does not build a zeroed `T` on the stack to copy.

### Arrays on the stack

The verifier keeps a word of the stack that was stored whole, or stored to at its start, as a saved register,
a zero included. A write through a pointer it knows a range for and not the place of, which is what a store
through a slice in a loop is, undoes that for the bytes it may reach and for no others. If those are the
first bytes of a word and not all of it, the word can no longer be read whole: "invalid read from stack", or
"invalid size of register fill". Whether a program runs into it depends on how exactly a kernel follows the
loop.

So a local variable with an array in it is kept as plain bytes. `zeroArray` zeroes it with two stores of half
a word, the second of which is not at the start of the word, and `plainBytes` follows every store into it
that is at the start of a word with a byte of that word read and put back. That costs about one instruction
in a hundred over the examples and tests.

## Addresses are lazy

This is the least obvious idea in the code, and most of the rest leans on it.

SSA computes addresses as values: `t1 = &t0[23]`, `t7 = &t6.field`. The compiler does **not** compute them.
`FieldAddr`, `IndexAddr`, `Alloc` and `Global` emit nothing where they are defined. When a load, a store or a
call uses one, `addrOf` walks back up the chain and produces an `addr`:

```go
type addr struct {
	kind addrKind  // aFrame, aPkt, aGlobal or aPtr
	base ssa.Value // the pointer or packet slice it starts from
	off  int64     // constant offset
	idx  []index   // run-time array indexes
	kernel bool    // goes through a //bpf:kernel struct
	relo []rt.FieldRef
}
```

`ea` then turns the `addr` into a base register and an offset for one `load [base+off]` instruction, emitting
whatever check the kind needs:

| Kind      | Base                                                | Check emitted by `ea`                 |
| --------- | --------------------------------------------------- | ------------------------------------- |
| `aFrame`  | R10                                                 | none; offsets are constant            |
| `aPkt`    | the slice's pointer                                 | `ptr + off + size > data_end` → panic |
| `aGlobal` | a direct pointer into the data map (`LoadMapValue`) | none                                  |
| `aPtr`    | the pointer value                                   | none                                  |
| `aMem`    | the array of a memory slice, plus the element       | index against the slice's range       |

Run-time indexes (`a[i]`) are added by `addIndexes`, which emits Go's bounds check for each. The same check
gives the verifier the range it needs.

There are two reasons for doing it this way:

1. The verifier tracks context, packet and map-value pointers by _base plus constant offset_. A pointer that
   was computed, stored on the stack, and reloaded is much harder for it to follow.
2. The packet bounds check has to cover the exact bytes of the access, and the size is only known at the use.

A conversion such as `(*ethhdr)(unsafe.Pointer(&pkt[0]))` is treated the same way (`ptrCast`): the result
stays "the packet at offset 0", so `eth.proto` becomes a checked packet access like `pkt[12]`.

Within one basic block, `pktChecked` remembers how many bytes of each packet slice have already been checked,
so a second access to lower offsets needs no new check. Resizing the packet clears it.

The cost of laziness: when an address _is_ needed as a value (passed to a function, say), `use` computes it on
the spot.

## Loads that were not needed

Code is generated one SSA instruction at a time, and each fetches what it needs from the frame: the packet
pointer for every access to the packet, the end of the packet for every bounds check, a value that was stored
the instruction before. Often a register still has it.

When the code of a function is complete, `emitter.forward` (`peephole.go`) goes over it once and follows, for
every 8-byte slot of the frame, which registers hold its value and whether the value is a known number. A
load of a slot into a register that already holds it is removed; a load of a slot that another register
holds becomes a move, and a load of a known number becomes that number. It only ever looks at loads from the
frame, so nothing else about the code changes.

What is known is dropped wherever it could be wrong: for a register when it is written, for a slot when it
is written through the frame pointer, and for everything at a call or a store through any other pointer,
either of which can reach into the frame. At a label that is only jumped to from further up, what is known is
what all of those jumps and the instruction before agree on; at a label that is jumped back to, at the start
of a function and in the body of a map loop, nothing is.

## Moves that were not needed

The code generator computes a value in whichever register is free and then moves it to where it is to live,
or moves a value to a scratch register only to use it there once. `emitter.copies` (`copies.go`) runs after
`forward`, which itself turns loads into moves, and takes such moves out in two ways:

- **Forward.** After `rA = rB`, while neither register changes, `rA` can be read as `rB`. If every reader of
  `rA` up to the point where it is dead can be rewritten so, the move goes.
- **Backward.** If `rH = rT` is the last use of `rT`, and `rT` was computed just before in a straight line of
  code that does not touch `rH`, that code computes in `rH` to begin with.

Both only rename registers within code that has no label and no jump in it, so the verifier sees the same
values with the same relations between them. No register becomes a copy of another that was not one before,
which matters: `third` and the search for a byte go out of their way to make a value the verifier does _not_
link to its source. Whether a register is dead comes from a liveness analysis over the instructions of the
function (`liveOut`), redone after every move that is taken out. `operandsOf` is the one place that says
which registers an instruction reads and writes; a call reads R1 to R5 and writes R0 to R5 as far as these
passes are concerned.

Together the two passes take 7% of the instructions out of the test programs (a quarter of the loads from
the frame, a fifth of the moves), and the verifier has 2 to 8% less to do. Run time is not measurably
different. `GO2BPF_NOFORWARD=1` turns both off, to compare.

## Slices

`slices.go` has the details; this is the outline.

A slice is one of two kinds, and the verifier wants them checked differently.

| Kind   | Cut from                                              | Three words            | An access is safe when             |
| ------ | ----------------------------------------------------- | ---------------------- | ---------------------------------- |
| packet | `ctx.Packet()`                                        | pointer, data_end, len | its end is at or before `data_end` |
| memory | an array: on the stack, in a map value, package-level | array address, lo, hi  | `lo + i` is below `hi`             |

For packet memory, a comparison with `data_end` is the only proof the verifier accepts. The length is there for
Go: `pkt[2:6]` has four bytes whatever follows it in the packet. A packet slice that runs to the end of the
packet (a _tail_: `ctx.Packet()`, `pkt[n:]`) needs only the `data_end` check; one with its own end (a _cut_) is
checked against its length as well.

For other memory the verifier wants an offset it can prove to be inside the object. That is why a memory slice
is not "pointer to the first element, and a length": with `s := arr[n:]` the verifier cannot tell that
`pointer + i` stays inside `arr` when `n` is not a constant, because it does not relate the bound on `i` to
`n`. Keeping the array's address and the range, `s[i]` is element `lo + i` of the array, compared with `hi`,
and `hi` is a number the verifier knows to be at most the array's length from the moment the slice was cut.
When `lo` is known to be 0 (`arr[:]`, `arr[:n]`), one comparison does.

Both kinds have the same Go type, so the kind of each slice value is worked out from where it comes from
(`compiler.slices`), per function. A function with slice parameters is compiled once for each combination of
kinds it is called with; the variants other than "all tails of the packet" get a suffix (`sum$m`, `sum$c`).

One more thing the verifier dictates: a function cannot give its caller a pointer into the stack, in R0 or
through memory. A function that returns a slice of the array its parameter is a slice of (`return s[n:]`)
therefore returns only the range, and the caller fills in the array from its own argument (`sliceInfo.alias`).

### Strings

A string is a slice of bytes with another type (`strings.go`): the same three words, the same two kinds, the
same code for `len`, indexing, slicing and passing around. `isSlice` is true for both. What is different:

- A string constant is a memory slice of the data map, where its bytes are stored like a `bpf.Printf` format.
  Constants do not belong to a block, so their slices are made in the frame once, on entry
  (`stringConsts`), for those that are used as values. A constant that is only compared with does not need
  one.
- `string(b)` is an `ssa.Convert` that copies the three words.
- `==` goes to `bytesEqual`, as do `strings.HasPrefix` and friends. Against a constant it is a length check,
  one bounds check for all the bytes, and a load and a compare with an immediate per byte. Otherwise it is a
  loop.

The bounds checks inside these cannot fail, since the lengths were compared first, but the verifier wants to
see them. `quietly` compiles them with `failTo` set, so that they jump to "not equal" instead of to the panic
exit, and comparing strings does not make a function one that can panic.

Searching, ordering, trimming and cutting (`strfuncs.go`) are loops of the same kind, and the comment at the
top of that file says what keeps them affordable for the verifier. In short:

`LastIndex` and `Count` (`strmore.go`) share a walk over every place where the string looked for can start.
Whether it is there is a number, not a branch: the bytes that differ are collected with `xor` and `or`, and
only nothing collected gives 1. The walk checks that the first byte of each place is a byte of the string
even though it knows it is, because that check is what ends the loop for the verifier, which has been made to
forget both lengths. `Count` leaves out the places inside the one it counted last with a countdown that is
arithmetic as well. A set of characters (`IndexAny`, `Trim`) is compiled into a few instructions per
character, which is why it has to be a constant.

- They count up from zero. The bounds check of an element fails for the verifier once a counter it knows
  exactly reaches the size of the array, and that is what ends the loop for it. `LastIndexByte` and the right
  side of `TrimSpace` therefore go through the string from the start, and update what they remember with
  arithmetic instead of a branch per byte.
- Every result goes through `forget`: read back as part of a word on the stack, it is a number the verifier
  knows nothing about, the same on every way out of the loop. "Not found" is made one of those numbers too
  (the index plus one, with one taken off afterwards), so that found and not found continue as one state.
- A part of a string (`part`) is made from such numbers, held to the length of the string by comparisons the
  verifier can follow. The out-of-range side of each comparison is placed after the rest of the code: the
  verifier goes straight on first, and "any number up to the limit" then covers "the limit" when it comes back
  for the other side.
- A part that starts where its string does keeps the packet pointer it had. A pointer that has moved by a
  number the verifier does not know has to earn its reach again, one access at a time.

The kinds of the results (`slices`, `partOfArg`) are those of the first argument, as for `bpf.CString`.

### How far a packet pointer goes

The verifier stops following a packet pointer when its fixed offset, the largest value of what was added to
it at run time, and the size of the access add up to more than 64k (`MAX_PACKET_OFF`): the comparison with
`data_end` then teaches it nothing, and the access after it is refused. What counts is the range of what was
added, so `p[a:][i]` with a and i both below 64k is already too much. The compiler hands the 64k out
(`pktReach`): a slice that starts at a variable place may start up to `pktStart`, 16k, a variable index is at
most `pktIndex`, 32k, and the last quarter is for constant offsets. A slice that is `ctx.Packet()` cut at
constants keeps the whole range for its index.

A memory slice with several bytes accessed at once is checked as "the last of them is below `hi`", not "the
first is below `hi` less the size": `hi` less a constant can be negative as far as the verifier knows, and it
learns nothing from an unsigned comparison with that.

### Keeping the verifier's work down

The verifier follows a loop round by round, and after it continues once for every way the loop can end,
unless two of those states are the same to it. Three things the generated code does are only there to make
them the same; none changes what the program computes.

- **Lengths are compared in a copy** (`third`). The verifier knows that a register loaded from a stack slot
  holds the same number as the slot, and applies what a comparison says about the register to the slot and to
  every copy of it, in all frames. After `for i := 0; i < len(s); i++` it would know the length of `s`
  exactly, and of the slice in the caller that `s` was passed from. A shift by 0 after the load gives the
  register a number of its own, with the same bounds.
- **A packet slice with a known length is checked against `data_end` at once** (`pktKnown`): when it is cut
  with a constant end, `pkt[8:24]`, and after `if len(pkt) < n` (`longEnough`). Otherwise the verifier learns
  how much of the packet is there one access at a time, and that knowledge, which is kept with every pointer
  into the packet, differs after every round of a loop.
- **The index found by a search is forgotten** (`indexByte`): it is written to the stack as half a word and
  read back, which leaves the verifier with a number between 0 and 2^32 instead of "5 on this path, 6 on that
  one". `bpf.CString` then bounds it by the length of its argument again.

Where a program still takes the verifier long, the usual reason is the same: a number that is a different
constant on each path, and that is still needed later.

## Function Bodies

`fgen.run` compiles one function:

1. `prepare` picks two small peepholes: struct loads that fold into their only use (`elide`), and comparisons
   that fold into the branch that follows (`fused`). It also finds `bpf.Printf` calls.
2. `allocRegs`, then `planReuse`.
3. Take the parameters (see below).
4. For each basic block, in SSA order: emit a label, then `instr` for each instruction. `instr` is the big
   switch; reading it top to bottom is the quickest way to see what is supported.

### Control flow

Blocks are laid out in the order SSA gives them. `jump` omits a jump to the block that comes next. `branch`
inverts the condition when the true branch comes next, so it can fall through.

SSA phi nodes are compiled as assignments on the incoming edges (`phiMoves`): before jumping to a block, the
jumping block assigns that block's phis. When phis of one block read each other (a swap in a loop), they go
through temporaries (`phiTmp`) so the assignment is parallel.

Labels are strings. `emitter.label` attaches pending labels to the next instruction emitted; cilium/ebpf
resolves the references to offsets.

### Arithmetic

`binop` keeps Go's semantics where BPF differs:

- Division or remainder by a variable gets a zero check that panics. BPF would return 0.
- Signed division divides the magnitudes and fixes the sign afterwards. BPF only has signed divide
  instructions since Linux 6.6.
- A shift by a variable gets a check for counts of 64 or more. Go defines the result; BPF masks the count.

## Range loops

The verifier follows a loop round by round. `iter.go` compiles range loops to the kernel's number iterator
instead (`bpf_iter_num_new`, `_next`, `_destroy`), which the verifier checks by going round until its state
stops changing.

go/ssa leaves no "range" in the code, but its shape is one no other loop has: a block that adds one to a
counter, compares the _new_ value with the bound and branches (a three-clause loop compares the old one).
`rangeLoopAt` recognises that block, and finds the loop around it, the one block it is entered from, and the
blocks outside it that it jumps to.

- Where the loop is entered, the iterator is made, for the range from the first number the block would
  produce to the bound. A bound above the kernel's 8388608 is a panic: the iterator would be empty.
- In place of the add, the comparison and the branch comes a call of `bpf_iter_num_next`, and the counter is
  what it points at. A comparison with the bound follows that is never true: the verifier knows nothing
  about the number otherwise, and an index needs a bound.
- The verifier wants the iterator destroyed on every way out. Those are many (`break`, `return`, `goto`, a
  panic), so a flag in the frame says whether the iterator exists, and the exit blocks of the loop, every
  `return` and the panic exit destroy it if it does (`loopLeave`).

A range loop with a constant bound of at most `plainRounds` is left alone, and so are all of them in program
types that older kernels do not let call kernel functions (`compiler.iterLoops`).

## Range over a map

A program cannot ask a map for its next key. What there is, is `bpf_for_each_map_elem`, a helper that calls
a function of the program for every entry. `each.go` compiles the body of `for k, v := range m` as that
function.

A loop body is not a function: it uses the variables around it and leaves in four ways. Go would make a
closure. Here the body runs on the frame of the function it is in:

- The helper hands the function it calls a pointer of the caller's choosing. That is the caller's frame
  pointer, and the body keeps it in R9. Every SSA value has the same place in the frame for both, so the body
  is compiled by the same code as any block, and `fgen.emit` replaces R10 by R9 while `g.cb` is set.
- Values in registers are stored in the frame before the helper is called and reloaded after, and the body
  loads them on entry and stores them on the way out (`saveHomes`, `loadHomes`). R9 is not a home in such a
  function.
- The body returns 0 for "next entry" and 1 for "stop". Before a stop it stores the reason in the frame. The
  code after the helper call (`eachLeft`) jumps to the block a `break` or `goto` was aimed at, makes the
  function's return, or goes to the panic exit. Phi assignments of an edge out of the body are made in the
  body, into the shared frame, so the target block finds them as from any predecessor.
- A jump to the loop's head, a `continue`, becomes "return 0" after the head's phi assignments.

`fgen.blockLabel` does the redirection: while the body is compiled, the label of a block outside it is the
label of the piece of code that returns to the helper with that block's number.

A function is one run of instructions, so the body cannot stay where it is compiled, in the middle of its
function. It has to be compiled there, between the blocks and the function's exits, because only then is it
known which exits it uses; `emitter.toEnd` moves it behind the function afterwards.

Two things are given up for this. `planReuse` is off in such a function: it frees stack space in the order
the code is laid out, which the body is not. And the verifier refuses to store a pointer to the stack through
a pointer to another frame, which is what a slice of a local array is; `stackSlice` reports that as an error
at compile time.

### clear

`clear(m)` uses the same helper with a body the compiler writes itself. The kernel calls the body with the map
in R1 and a pointer to the key in R2, which is where the helper that deletes an entry wants them, so the body
is three instructions: the call, a zero result to go on to the next entry, and the return. It is emitted
behind the function, after the bodies of its own map loops (`clearFuncs` in `cmp.go`). `clear` on a slice is
a loop that stores zeros in every element, of the same shape as `copy`.

## Panics

A Go panic (index out of range, division by zero, explicit `panic`) cannot unwind anything in BPF. Instead:

- Each function that can panic has one `name.panic` label at its end.
- In the entry function it returns 0 from the program, or -1 (`-EPERM`) if the program is a security hook
  (`compiler.panicResult`): there 0 would mean "allowed".
- In a called function it returns 1 in R0. The caller checks R0 after the call and jumps to its own panic
  label, so the panic propagates up.

`mayPanic` decides statically whether a function can panic. For those functions R0 is taken by the status, so
their real results travel through a hidden pointer (next section).

### recover

A function that can be recovered keeps a word in its frame that is 1 while it is panicking. A function that
calls `recover` gets a pointer to such a word as one more parameter: where it is deferred, the word of the
function deferring it, and where it is called like any other function a pointer to a zero, so that `recover`
gives nil. `recover` reads the word and sets it to zero. When the deferred calls are done, a panicking
function whose word is zero does not tell its caller that it panicked: it goes to the block go/ssa makes for
this (`Function.Recover`), which loads the named results and returns them. That block is only reached from
there, so a jump to it that is never taken stands at the start of the function, to give the verifier a path
to it in a function that turns out not to panic at all.

## Function literals

A function literal that uses variables of its surroundings is a closure in Go: a function with the variables
it captured, which can outlive the call that made it. BPF has no heap for the variables and no call of a
function that is only known at run time. What is compiled (`closures.go`) is the closure that goes nowhere:
called or deferred in the function that makes it.

go/ssa has prepared this. A captured variable is an `Alloc` that is read and written through its address by
everyone; the literal is a function whose `FreeVars` are such addresses; and where the literal stands there
is a `MakeClosure` with the addresses as its `Bindings`. So:

- a call of a `MakeClosure` passes the bindings after the arguments (`callArgs`), as does a `defer`;
- the function takes its free variables after its parameters, one pointer each (`fgen.run`);
- `MakeClosure` itself compiles to nothing, and is an error if anything but a call uses it or is given it.

The variables stay in the frame of the function they belong to. A literal in a literal passes on pointers it
was given.

## Functions as arguments

There is no indirect call, so a function that is given a function is compiled once per function it is given
(`funcvals.go`), by the mechanism that compiles one per kind of slice: the variant. Behind the letters for
the slices, the name of a variant has an `F` and one number per _place that holds a function_, `apply$mF3`:
the parameters that are functions, then, for a literal, the variables of the functions around it that are
(`slots`). The numbers are entries of `c.fnTable`: a function, and for a literal the entries its own function
variables stand for (`boundFn`). `n` is nil.

- `fnValue` works out which entry a value is in a variant: a `*ssa.Function`, a `MakeClosure`, a
  `ChangeType` of one, the nil constant, a parameter (`slot` reads it from the variant), or a load from a
  variable that is stored to once (`setOnce`) or that is a place of the function.
- `calleeOf` is `StaticCallee` with that added, and is what `call`, `defer`, the slice analysis and the
  register allocator ask.
- `callArgs` gives what a call passes: the arguments without the functions, then what the called literal
  carries, then what the passed literals carry; and the `F` part for the callee's variant.

What a literal _carries_ are the pointers to its variables (`carried`), without the ones that hold a function
and with what the functions in those carry. In the function in the middle they are extra parameters
(`ownVars`, `hidden`), named by the literal's own `FreeVar` values, which are values that no instruction of
that function has as an operand: so they have a slot in the frame for the whole function and never a
register. A method value is a `MakeClosure` of a function go/ssa made, with the receiver as its one binding;
`ours` knows these by the method they are for, and a receiver that is a struct is carried as structs are
passed.

A function with a call through a parameter is one that may panic (`mayPanic`), whatever it is given: that
decides how results come back, and has to be the same for all its variants.

Variables that hold functions compile to nothing: the `Alloc`, the `Store` and the load are skipped, and
`funcVar` reports one that is not known. A store through a literal's free variable is not skipped, so a
variable that a literal assigns to is an error there.

A captured slice is a slice variable in the frame, which there was none of before: slices are SSA values.
For `slices.go` such a variable is a cell with a kind of its own, the join of what is stored in it, and a
load from it has that kind. A literal gets the kind of each cell it uses with the kinds of its slice
parameters, in the same variant string, so it is compiled once per combination like any function. It may
not store into the cell: the kind would then depend on the callee as well.

## Interfaces and errors

An interface value is two words, the tag of the type in it and the value (`ifaces.go`), and to the rest of
the compiler a small struct: `kindOf` says `kAgg`, so it lives in the frame, is copied, passed and returned
as structs are, and is kept out of maps and package-level variables by `plain`. The value is one word, a
pointer or an integer; `MakeInterface` of anything else is an error.

The tags are handed out over the types that any `MakeInterface` in the package's own functions puts into an
interface (`boxed`, sorted by name so that the numbers are the same every time). 0 is nil and 1 is what
`recover` gives. From that:

- `TypeAssert` to a type is a comparison with its tag; to an interface, with the tags of the types that have
  its methods (`implementers`). With the second result it fills a tuple, without it a mismatch is a panic.
- A call of a method through an interface (`invoke`) keeps tag and value in two temporaries, and for every
  implementer compares the tag and calls that type's method with `callFn`, which is the second half of
  `call` and takes the receiver from a slot instead of from the arguments. `go/ssa` gives the method
  (`LookupMethod`), a wrapper where the type in the interface is a pointer and the method is on the value.
  The result is always in memory (`inMem` in the register allocator), because one implementer may give it
  back in R0 and another through the result pointer.
- `==` compares both words; with `nil`, the tag.

The verifier follows this well, because the tag is a constant on every path that made the value. It does not
let a function store a pointer to the stack through its result pointer, which is what returning an interface
with the address of a caller's variable would be: that is a limit of the kernel, and is in the manual.

An `error` is not such a value but one word, as before: `kindOf` says `kScalar` for exactly the type `error`.
The word is 0 or the number of the error. `errors.New` gives the number of the call instruction (`errID`); a
read of a package-level variable of type `error` is the number of the `errors.New` that the package's `init`
stores in it, if that is the only store anywhere (`sentinel`), so such a variable takes no room in the data
map. For a package that is not compiled here there is no `init` to look at, and its error variables are
numbered by their name, negative. The parsers of `strconv` give the numbers of `strconv.ErrSyntax` and
`strconv.ErrRange`.

## defer

There is no list of deferred calls, because there is no heap to keep it on. A `defer` statement that is not in
a loop runs at most once per call of its function, so each one gets a flag and room for its arguments in the
frame (`deferSite`). The statement stores the arguments and sets the flag.

A function with `defer` statements has one piece of code that makes the deferred calls, `name.exit`
(`runDefers`). go/ssa puts a `RunDefers` instruction before each return, and before the loads of the named
results that the return hands back, since a deferred call may change those. At that instruction
(`deferPoint`) the function stores a number for this return in a slot and jumps to `name.exit`, which goes
through the statements last one first, calls those whose flag is set, clearing the flag first, and then
jumps back to the return whose number is in the slot. The panic exit stores 0 there: no return to go back
to, and `name.exit` returns the panic status itself. A deferred call that panics jumps to the panic exit,
which comes back for the rest.

"Last one first" needs no bookkeeping: without loops, the statements that ran did so in the order of a
topological sort of the blocks, so the reverse of that order is the reverse of the order they ran in.

The verifier follows the flags exactly, since each is a constant on any one path. That is why a deferred
release of a kernel reference satisfies it on every path, the panic exit included.

## Calls

Calls to other functions of the package become BPF-to-BPF calls. A program is its entry function plus every
function reachable from it, all in one instruction stream (`compileProgram` works through a queue). There is
no inlining.

The calling convention, in machine words:

| Go                                                                     | Passed as                                                                                                            |
| ---------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| scalar                                                                 | one word                                                                                                             |
| slice                                                                  | three words; see "Slices"                                                                                            |
| struct or array                                                        | one word: a pointer to the caller's copy. The callee copies it into its own frame, which gives Go's value semantics. |
| results that do not fit R0, or any result of a function that may panic | a hidden first word: a pointer into the caller's frame where the callee stores them (`resultPtr`, `returnViaPtr`)    |

BPF has five argument registers. With five words or fewer they go in R1–R5. With more, R1–R4 carry the first
four and R5 points to a block in the caller's frame holding the rest.

The callee has its own R6–R9 (the kernel saves them), so register homes survive calls with no work.

### Libraries

`Compile` loads the package, and then again with the packages it imports that are its libraries
(`libraries`): the ones in the same module, package `bpf` itself for its `packet.go`, and what is
under `klib/`, which programs do not import. SSA is built for all of them, and `c.ours(fn)` says whether a function is one to compile, of
the package or of a library, where the test used to be `fn.Pkg == c.spkg`. Nothing else changes: functions
are compiled when a call to them is found, so of a library only what is used ends up in a program. The name
of a library function in the output has its package in front, `bpf.Packet.Sum`.

Package `bpf` is the odd one: nearly all of it is what the compiler knows by name, with Go bodies that only
run in tests. `packet.go` is the exception, the methods of `bpf.Packet` are compiled from their source, and
`ours` tells the two apart by the file a function is in.

Package-level variables are only looked for in the package itself, which is what keeps maps and variables
out of libraries: `global` reports the others.

### A range over a string

`for i, r := range s` is a `Range` and a `Next` in SSA, and every `Next` decodes a rune. The decoding is Go:
`StringNext` in `klib/lang`, a package the compiler loads itself when one of the packages it compiles has
such a loop (`rangesString`, in `libraries`), and calls once a round (`strrange.go`). Its two results are
written straight into the tuple of the `Next`. What the loop keeps is where it is in the string, one word
in the frame; the string itself stays where it was, because `useSites` counts every `Next` as a use of it.

Where the program may call kernel functions the loop has the kernel's iterator too, of as many rounds as
the string has bytes, the most there can be. It is only asked whether there is another round. That is what
makes the verifier check the loop like a range over numbers, until what it knows stops changing; but it only
lets go of numbers it never had to know exactly, and here it would know all three: the position is 0, then
1, then 2, and the size and the rune are a different pair on every path through `StringNext`, each of which
it would follow to the end of the round on its own. So the compiler makes it forget them (`forgetSlot`): an
atomic add of 0 to a word in the frame changes nothing, and after it the verifier takes that word for any
number. Without the iterator the loop is left plain, and the numbers known: the verifier goes through it
round by round, which works for strings that are short.

### Packages of the standard library that are written again

`std.go` maps `unicode/utf8` and `net/netip` to `klib/utf8` and `klib/netip` in this module. `libraries` adds
the package under `klib/` whenever the standard one is imported, so it is loaded with its source like any
library; `shim` finds, for a function or method of the standard package (which has no body here), the one of
the same name there; and `static`, which is `StaticCallee` with that applied, is what everything that asks
where a call goes uses. From there on it is a call of a library function.

Only what cannot be compiled as it stands is written again. `utf8.RuneCount` and `utf8.Valid` are loops
the verifier does not follow, and use what the compiler does not have (a slice with three indices, `range`
over a string), so `klib/utf8` has ones that go a byte at a time; `utf8.RuneLen`, `utf8.EncodeRune` and
`utf8.DecodeRune`, with its tables in package-level variables, are plain Go, and those
are compiled from the standard library's own source: `stdSource` lists them, `libraries` loads
the package itself with its source too, and `ours` takes of it the listed functions (`fromSource`), the
unexported ones they call and the function literals in them. The constants need nothing at all, they are
numbers by the time the compiler sees them.

The same goes for packages that have nothing under `klib/`: `sort.Search`, `hex.Encode`,
`adler32.Checksum`, `utf16.EncodeRune`, the `slices` functions that take a function, `time.Duration.Round`
(a method is listed as `Duration.Round`). A function that the compiler makes instructions of itself, an
intrinsic, comes first, so `slices.Index` stays what it was while `slices.IndexFunc` is compiled from
`slices`. Two libraries can have one name, and the names of functions in the output get more of the path
where they do (`pkgLabels`).

The list is there so that a function in neither place is said to be not available, not found not to
compile somewhere under `GOROOT`. Every one in it is run in the kernel against plain Go by `TestStdSource`;
what is in it compiles from the source of the Go that is installed, so a Go release can in principle
change that, and that test is what says so.

The types on the two sides must be laid out alike, because a `netip.Addr` goes from the program to
`klib/netip`'s functions as the 24 bytes it is. The standard library's ends in a `unique.Handle`, a pointer;
`klib/netip` has a `uint64` there, 0, 1 or 2. `isNetip` makes the compiler treat the three types as plain
values without a pointer (`plain`, `hasPointer`), which is what lets them into maps and the data map, and
`rt/netip.go` rewrites that word on every way in and out (`out`, `in`, `fromKernel`): it finds the addresses
in a type by reflection once, and never writes a number where Go has a pointer. `klib/netip`'s own test
checks the sizes and offsets against the standard library, and every function against it on random
addresses; `klib/utf8`'s does the same.

Both packages are written with the stack in mind: a function that takes an `Addr` copies 24 bytes, so what
they do among themselves goes through pointers.

`SliceToArrayPointer`, the `[4]byte(p[4:8])` that makes an address of packet bytes, is an address like
`IndexAddr`: nothing is computed where it stands, and the load of the array checks the bounds for all of it.

### Global functions

`//bpf:global` (`global.go`) changes very little of the above: the function is compiled and called as any
other. What changes is what the kernel is told. `rt.Func.Global` gives the function global linkage in the
type information, and its `rt.Param`s say what each word is, since that is all the verifier has to go on
when it checks the function by itself: a number, the context (`Ctx`: a pointer to a struct with the
kernel's name for the context of this program type, or, where there is none, a `void *` tagged `arg:ctx`),
or a pointer to `Size` bytes of memory. A struct passed by value and the hidden result pointer are pointers
to memory too, which is why both keep working.

Three things follow from the kernel knowing nothing else:

- A pointer to memory may be nil as far as the kernel is concerned, so `globalParams` compiles a check of
  each one before the parameters are taken. A nil pointer returns the panic status, which makes every such
  function one that `mayPanic` (and so `panicky` is reset for each program: it depends on which parameter
  is the context).
- A number parameter is narrowed to its Go type on entry. An ordinary function relies on the caller having
  done that.
- The caller's copy of whatever a pointer points to is unknown after the call, so only plain memory is
  allowed there and in the results.

### Intrinsics

Before treating a call as a user function, `call` looks the callee up in the `intrinsics` table in `calls.go`,
keyed by the function's full name. An intrinsic is a Go function that emits code in place of the call. That is
how `bpf.KtimeGetNs` becomes a helper call, `bits.ReverseBytes16` a byte-swap instruction, and
`atomic.AddUint64` an atomic add.

Anything not in the table and not in the package being compiled is an error: "X is not available in BPF".

## Maps, Channels and Package-level Variables

`collectVars` records every package-level `map` and `chan` as a `Map`. They never exist as values: `mapOf`
resolves an operand back to its variable, and `mapPtr` emits a `LoadMapPtr` that references the map by name.
cilium/ebpf fills in the file descriptor when loading.

- `m[k]` → `bpf_map_lookup_elem`, then a copy out of the value, or zeroes
  when the key is missing.
- `m[k] = v` → `bpf_map_update_elem`.
- `map[K]*V` → the lookup result is used directly as a pointer into the map
  value. No copy, and writes through it update the map in place.
- `ch <- v` → `bpf_ringbuf_output`.

A map with a pointer to a `//bpf:kernel` struct as its key is a per-object map (`storage.go`): task, socket,
cgroup or inode storage, by the kernel name of the struct. It has no key in the usual sense. The helper takes
the object, and the verifier wants a pointer it knows the type of, which `typed` decides at compile time so
that the error has a Go position.

- `m[obj]` → `bpf_task_storage_get(map, obj, NULL, 0)` and its siblings.
- `m[obj] = v` → the same with `BPF_LOCAL_STORAGE_GET_F_CREATE` and `v` as the initial value. The helper
  ignores that value for an object that already has one, so `v` is copied into the result as well.
- `delete(m, obj)` → `bpf_task_storage_delete`.

The less common kinds are in `maptypes.go`, and each borrows the Go construct that is nearest:

- A `//bpf:queue` or `//bpf:stack` channel: `ch <- v` → `bpf_map_push_elem`, and a `select` with one receive
  and a `default` → `bpf_map_pop_elem` straight into the value's place in the select's result tuple.
- A `//bpf:bloom` `map[K]struct{}`: assignment → `bpf_map_push_elem`, the comma-ok lookup →
  `bpf_map_peek_elem` on a copy of the key (the kernel declares that it may write there). To the kernel the
  Go key is the value and there is no key.
- `map[K]map[K2]V` is a hash (or array) of maps; `Map.Inner` describes the inner maps. A lookup in the outer
  map gives a pointer to a map, which is the one case of a map as a value: `kHandle` values take a word,
  `innerOf` finds the outer map from the `ssa.Lookup` the value comes from, and `mapArg` puts either a
  `LoadMapPtr` or that pointer in the helper's argument, with the nil check the verifier wants. On nil a read
  skips the helper, as does `delete`, and an update panics.
- `bpf.DevMap`, `CPUMap` and `XSKMap` variables are found by their type (`specialMap`), like `bpf.StackMap`.
  Their `Redirect` method is an intrinsic for `bpf_redirect_map`.

A `map[K]*bpf.Sock` is a sockhash or, with `//bpf:array`, a sockmap. A socket taken out of one is a
reference that the verifier wants released, which Go has no way to express, so no Go value ever holds one:
`m[k] = ctx.Sock()` in a sockops program is `bpf_sock_hash_update` on the context (`ctx.Sock()` itself
compiles to nothing), `bpf.MsgRedirect` passes the key on, and `bpf.SkAssign` is lookup, `bpf_sk_assign` and
`bpf_sk_release` in one.

An array of functions is a program array (`tailcall.go`). `stages[i](ctx)` is an `IndexAddr`, a load and a
call through the loaded value in SSA; `findTails` matches that shape, skips the first two, and the call
becomes `bpf_tail_call` followed by a jump to the panic exit, since coming back means the slot was empty. Any
iterator the function holds is destroyed first, as the verifier insists. `if f := stages[i]; f != nil {
return f(ctx) }` cannot be compiled as a test followed by a call, because nothing can read a slot. Instead
the branch itself becomes the tail call and falls through to the nil successor; the block with the call is
then unreachable and is left out (`dead`), which is why it may hold nothing else. The slots a declaration
fills in go to `MapSpec.Contents` by program name, which cilium/ebpf resolves when loading.

The kernel refuses to make a per-object map without type information, so `Result.CollectionSpec` builds BTF for the
value from `go/types` (`btfOf`), where the generated code uses reflection (`rt.BTFOf`). The key's BTF is a
32-bit integer: the file descriptor userland names an object by.

Other package-level variables live in one array map with a single entry, the _data map_ (`pkgdata`). `global`
assigns each variable an offset in it on first use and writes its initial value into `Result.DataInit`. Kernel
code reaches a variable with one `LoadMapValue` instruction; userland maps the same memory and reads it
through `rt.Var`.

The variables of a library are in the same map, under the name of their package (`part.weights`), with
`Global.Lib` set: the generated code and the object file leave those out. Their initial values are read from
the library's own source (`libraryVars`), with its type information. This is what lets `utf8.DecodeRune` be
compiled from the standard library as it is: its tables, `first` and `acceptRanges`, are such variables.

Format strings of `bpf.Printf` are stored in the data map as well.

### sync.Mutex

A `sync.Mutex` in a map value is `bpf_spin_lock`, and `Lock` and `Unlock` are the two helpers for it. The
kernel finds the lock by the type of the value, so a map with one is always made with BTF, in which the
mutex is a struct of that name of four bytes; Go's is eight, and the other four are a gap.

`findLocks` works out which instructions run under a lock: what follows a `Lock` up to the `Unlock` on every
path. The verifier refuses a call there, and so does `emit`, for whatever instruction it is that turns out
to be one. It also refuses to let the program end with the lock held. A `return` there is a compile error. A
panic there cannot be one, as every index into the packet can panic: `Lock` keeps the address of the lock in
the frame, and `panicLabel` sends a panic under the lock to a few instructions that give it back and then go
to the panic exit (`unlockStubs`). With a deferred `Unlock` none of that is needed, as the panic exit runs
the deferred calls.

### time.AfterFunc

A `bpf_timer` lives in a map value, so the compiler makes a map for them (`pkgtimers`, an array, hidden from
the generated code): one timer for every function that is given to `time.AfterFunc`, described to the kernel
with BTF in which the value is its own `bpf_timer`.

A timer has to be made (`bpf_timer_init`) and told what to call (`bpf_timer_set_callback`) before it can be
set. A program does both for all of its timers the first time it runs: its entry looks at a flag in the data
map and calls a function that is emitted behind the program (`timerSetup`). Where `time.AfterFunc` is called
there is then only a lookup and `bpf_timer_start`. Telling the timer what to call there too does not work for
a function that sets its own timer again: the verifier follows what a timer calls from the place where it is
told, and goes round ("infinite loop detected").

What the kernel calls is three instructions that call the Go function. `Stop` is `bpf_timer_cancel`, which
makes the kernel forget what the timer calls, so `Stop` and `Reset` tell it again; that is why they need to
know, at compile time, which function the timer is for.

## Object Files

`Result.ELF` (`elf.go`, `elfcore.go`) is the second way out of the compiler, next to `Generate`. Nothing in
code generation knows about it: it takes the same `Program`s, with their symbolic references, `Relos`,
`Funcs` and `Lines`, and spells out for a foreign loader what package `rt` otherwise does at load time.

- **Code.** A program is marshalled whole, which resolves its jumps, and then cut at its `Funcs`. The
  program's own function goes in the section named for its kind; the functions it calls go in `.text`. A
  call becomes a relocation: against the `.text` section symbol with the callee's position in the
  instruction for an ordinary function (this is how clang does it, and the only form cilium/ebpf takes),
  against the function's own symbol for a `//bpf:global` one. The address of a map-loop body is a
  relocation against `.text` too. libbpf insists on this split: it does not accept a call inside a program
  section without one.
- **Maps** are variables in `.maps` whose BTF type is a struct of pointers, libbpf's `__uint` and `__type`
  convention (`mapDef`). The initial contents of a program array are relocations in `.rel.maps`.
- **Variables.** A `LoadMapValue` on the data map becomes a relocation against `.data` with the offset in
  the instruction.
- **Kernel fields.** Each `rt.Relo` becomes a CO-RE record in `.BTF.ext`. The loader wants a local
  description of the struct to match against the kernel's, so `core` collects the fields the programs use
  and lays them out in an order and at offsets of its own; the instruction is patched to hold that made-up
  offset, which the loader checks before it replaces it. What kind of type each field is comes from the
  kernel's BTF when there is one at hand (`reduce`), else from the Go declaration (`fromGo`).
- **Kernel functions** are undefined symbols with an extern `FUNC` in the `.ksyms` section of the BTF.
- **Type information.** cilium/ebpf's `btf.Builder` writes the types. Its string table only has the names of
  types, and `.BTF.ext` needs more strings (section names, file names, source lines, field paths), so those
  are appended behind it afterwards and the header is patched.

`TestELF` loads every test package and example from its object file with cilium/ebpf's ELF reader and runs
the XDP programs both ways. libbpf is not a Go dependency, so that half is checked by hand with
`bpftool prog loadall`.

## Kernel Structs

A struct marked `//bpf:kernel task_struct` mirrors a few fields of a kernel type. The field offsets differ
between kernels, so they are not known at compile time.

- `addrOf` records the path of field names in `addr.relo` instead of adding an offset.
- `kernelPtr` emits `add reg, 0` and records the instruction index in a `rt.Relo`.
- When the program is loaded, `rt.Relocate` looks the fields up in the running kernel's BTF and patches the
  real offset into that instruction.

Reads go through `bpf_probe_read_kernel` by default (`kernelLoad`). In fentry, fexit and tp_btf programs the
verifier knows the type of some pointers, and those can be read with a plain load instead. `typed` decides
which pointers qualify: `bpf.Arg`, `bpf.CurrentTask`, and pointers loaded from fields of such pointers.

## Kernel functions

A function marked `//bpf:kfunc` (`compiler.kfuncs`) stands for a function of the kernel; its Go body, if it has
one, is ignored. A call puts the arguments in R1–R5 like a helper call and emits a call instruction whose
source register field says "kernel function" and whose immediate is the number of the function's BTF type in
the running kernel. That number is not known when compiling: the instruction is recorded as an `rt.Relo` with
the function's name, and `rt.Relocate` looks it up in the kernel's BTF when the program is loaded, as it does
for struct field offsets. cilium/ebpf passes such an instruction through as it is; its own handling of kernel
functions is tied to its ELF reader.

A pointer to a `//bpf:kernel` struct that a kernel function returns counts as `typed`, in every kind of
program.

## bpf.Printf

Go compiles `bpf.Printf("x=%d", x)` by building a `[]any`, which would need interfaces and a slice.
`findPrintfs` recognises that pattern before code generation, marks the instructions that build the slice as
`skip`, and remembers the original values in `printfArgs`. The call itself translates the format string to the
kernel's dialect at compile time and emits `bpf_trace_printk`.

`bpf.Sprintf` is `bpf_snprintf`. That helper takes its format from memory the verifier can read and nothing
can change, so the format goes into a second data map, `.rodata`, which has the flag that keeps programs from
writing to it and is frozen once it is filled. The name is what makes cilium/ebpf freeze it; in an object
file it is the section of that name, which every loader treats the same way.

## Source Information

`emitter.pos` records the source position of every instruction. From it `compileProgram` builds a line table,
and `rt.Annotate` attaches it to the instructions as BTF line info when loading. That is why verifier errors
quote the Go source line. `Funcs` does the same for function names and signatures.

## The Generated File

`Generate` in `emit.go` writes `zbpf.go`:

- an `Objects` struct with one field per program, map, channel and variable;
- `Load()`, which builds an `ebpf.CollectionSpec`, relocates, annotates and loads it;
- one `AttachX` method per program, depending on its kind;
- the instructions as Go literals, each with its source line as a comment.

`Result.CollectionSpec` builds the same spec in memory without generating code. The tests use it.

## Tests

`compiler/compiler_test.go` compiles the packages under `internal/tests/` and loads them into the running
kernel, so most tests need root.

The main technique is differential testing. The packages under test are ordinary Go that also builds natively,
because `bpf/` has real Go bodies. `TestArith` and `TestLang` run the same function in the kernel
(`prog.Test(pkt)`) and as plain Go on thousands of random packets, and compare the results. Any disagreement
is a compiler bug.

Other tests check maps, panics, kernel structs, line info, the rejected constructs (`internal/tests/bad`),
real attachment (TC, cgroup, uprobe, perf event), and that the generated file type-checks.

`go test -v` prints the assembly of every program it loads.

## How to Add Things

**A helper.** Add a stub with a doc comment to `bpf/helpers.go`, and one line to `intrinsics` in `calls.go`.
For a helper whose arguments are all scalars that line is `helper(asm.FnXxx)`. Add a use to a test package.

**A standard library function.** If BPF has an instruction or helper with the same meaning, or it is a
handful of instructions (`bits.go`) or a loop over a string that makes no new one (`strfuncs.go`), add it to
`intrinsics` under its full name (`"math/bits.ReverseBytes16"`) with a function that emits the code. A
function that gives back a part of its argument also goes in `partOfArg`.

**A program type.** Four places: the directive switch in `Compile` (program and attach type), the `Attach`
method in `Generate`, a context type in `bpf/` if the kernel passes a new one, and the table in the manual.

**A map type.** `collectVars` maps the `//bpf:` directive on the variable to an `ebpf.MapType`; `userType` in
`emit.go` picks the `rt` wrapper userland gets.

**A language construct.** Find which SSA instruction it becomes (dump the SSA for a small function), then add
or extend the case in `instr`. If it introduces a new kind of value, `kindOf` and `slotSize` come first.

## Debugging the Compiler

- `go run ./cmd/go2bpf -dump dir` prints maps, variables, relocations and the assembly without writing a file.
- To see the SSA, call `WriteTo(os.Stdout)` on the `*ssa.Function`, for example temporarily at the top of
  `fgen.run`.
- When the verifier rejects a program, the tests print its full log. Read it from the bottom: the last
  instruction listed is the one it refused, and the register state above it says what it believed about each
  register.
- A verifier error in generated code is a compiler bug by definition; a minimal reproduction in
  `internal/tests/` is the best report.
