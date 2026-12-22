package compiler

import (
	"github.com/cilium/ebpf/asm"
	"golang.org/x/tools/go/ssa"
)

// math/bits
//
// BPF has no instructions for counting bits or rotating, so these are short
// runs of shifts and masks. None of them branches: a branch per step would
// have the verifier follow every combination of them.
//
// Values narrower than a register are kept zero-extended (see norm), so the
// 64 bit code also serves the 8, 16 and 32 bit functions, with the width
// only mattering where a result depends on it.

// popcount leaves the number of one bits of R0 in R0. It uses R1 and R2.
func (g *fgen) popcount() {
	g.emit(asm.Mov.Reg(asm.R1, asm.R0)) // pairs
	g.emit(asm.RSh.Imm(asm.R1, 1))
	g.movImm(asm.R2, 0x5555555555555555)
	g.emit(asm.And.Reg(asm.R1, asm.R2))
	g.emit(asm.Sub.Reg(asm.R0, asm.R1))
	g.movImm(asm.R2, 0x3333333333333333) // fours
	g.emit(asm.Mov.Reg(asm.R1, asm.R0))
	g.emit(asm.RSh.Imm(asm.R1, 2))
	g.emit(asm.And.Reg(asm.R1, asm.R2))
	g.emit(asm.And.Reg(asm.R0, asm.R2))
	g.emit(asm.Add.Reg(asm.R0, asm.R1))
	g.emit(asm.Mov.Reg(asm.R1, asm.R0)) // bytes
	g.emit(asm.RSh.Imm(asm.R1, 4))
	g.emit(asm.Add.Reg(asm.R0, asm.R1))
	g.movImm(asm.R2, 0x0f0f0f0f0f0f0f0f)
	g.emit(asm.And.Reg(asm.R0, asm.R2))
	g.movImm(asm.R2, 0x0101010101010101) // their sum, in the top byte
	g.emit(asm.Mul.Reg(asm.R0, asm.R2))
	g.emit(asm.RSh.Imm(asm.R0, 56))
}

// bitLen leaves in R0 the number of bits needed to write R0, a value of
// the given width: every bit below the highest one is set, and the ones
// counted.
func (g *fgen) bitLen(width int32) {
	for sh := int32(1); sh < width; sh *= 2 {
		g.emit(asm.Mov.Reg(asm.R1, asm.R0))
		g.emit(asm.RSh.Imm(asm.R1, sh))
		g.emit(asm.Or.Reg(asm.R0, asm.R1))
	}
	g.popcount()
}

func onesCount(g *fgen, v *ssa.Call, args []ssa.Value) {
	g.reg(args[0], asm.R0)
	g.popcount()
	g.set(v, asm.R0)
}

func bitsLen(width int32) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		g.reg(args[0], asm.R0)
		g.bitLen(width)
		g.set(v, asm.R0)
	}
}

func leadingZeros(width int32) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		g.reg(args[0], asm.R0)
		g.bitLen(width)
		g.emit(asm.Neg.Imm(asm.R0, 0))
		g.emit(asm.Add.Imm(asm.R0, width))
		g.set(v, asm.R0)
	}
}

// trailingZeros counts the ones of ^x & (x-1), which has a one for every
// zero below the lowest one of x. A bit set just above the width makes the
// answer for zero the width.
func trailingZeros(width int32) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		g.reg(args[0], asm.R0)
		if width < 64 {
			g.movImm(asm.R1, 1<<width)
			g.emit(asm.Or.Reg(asm.R0, asm.R1))
		}
		g.emit(asm.Mov.Reg(asm.R1, asm.R0))
		g.emit(asm.Sub.Imm(asm.R1, 1))
		g.emit(asm.Xor.Imm(asm.R0, -1))
		g.emit(asm.And.Reg(asm.R0, asm.R1))
		g.popcount()
		g.set(v, asm.R0)
	}
}

// rotateLeft compiles bits.RotateLeft32(x, k) and friends. A negative k
// rotates to the right, which is what taking k modulo the width does.
func rotateLeft(width int32) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		g.reg(args[1], asm.R1)
		g.reg(args[0], asm.R0)
		g.emit(asm.And.Imm(asm.R1, width-1))
		g.emit(asm.Mov.Reg(asm.R2, asm.R0))
		switch width {
		case 64:
			// x<<k | x>>(-k mod 64): no shift by 64 when k is 0.
			g.emit(asm.LSh.Reg(asm.R2, asm.R1))
			g.emit(asm.Neg.Imm(asm.R1, 0))
			g.emit(asm.And.Imm(asm.R1, 63))
			g.emit(asm.RSh.Reg(asm.R0, asm.R1))
			g.emit(asm.Or.Reg(asm.R0, asm.R2))
		case 32:
			g.emit(asm.LSh.Reg32(asm.R2, asm.R1))
			g.emit(asm.Neg.Imm(asm.R1, 0))
			g.emit(asm.And.Imm(asm.R1, 31))
			g.emit(asm.RSh.Reg32(asm.R0, asm.R1))
			g.emit(asm.Or.Reg32(asm.R0, asm.R2))
		default:
			// In a register there is room to shift by the whole width.
			g.emit(asm.LSh.Reg(asm.R2, asm.R1))
			g.emit(asm.Mov.Imm(asm.R3, width))
			g.emit(asm.Sub.Reg(asm.R3, asm.R1))
			g.emit(asm.RSh.Reg(asm.R0, asm.R3))
			g.emit(asm.Or.Reg(asm.R0, asm.R2))
			g.emit(asm.And.Imm(asm.R0, 1<<width-1))
		}
		g.set(v, asm.R0)
	}
}

// addCarry compiles bits.Add64(x, y, carry) and bits.Sub64(x, y, borrow),
// which give a sum or difference and the carry or borrow out of it.
func addCarry(width int32, sub bool) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		dst := g.loc(v)
		g.reg(args[0], asm.R1)
		g.reg(args[1], asm.R2)
		g.reg(args[2], asm.R3)
		g.emit(asm.Mov.Reg(asm.R0, asm.R1))
		op := asm.Add
		if sub {
			op = asm.Sub
		}
		g.emit(op.Reg(asm.R0, asm.R2))
		g.emit(op.Reg(asm.R0, asm.R3))
		if width == 32 {
			// The operands are zero-extended: the carry is bit 32 of
			// the sum, and a difference below zero has all of the
			// upper bits set.
			g.emit(asm.Mov.Reg(asm.R4, asm.R0))
			g.emit(asm.RSh.Imm(asm.R4, 32))
			g.emit(asm.And.Imm(asm.R4, 1))
			g.emit(asm.Mov.Reg32(asm.R0, asm.R0))
		} else {
			// The carry out of bit 63, from the top bits of the
			// operands and of the result:
			//	sum:  (x & y) | ((x | y) &^ sum)
			//	diff: (^x & y) | (^(x ^ y) & diff)
			g.emit(asm.Mov.Reg(asm.R4, asm.R1))
			g.emit(asm.Mov.Reg(asm.R5, asm.R1))
			if sub {
				g.emit(asm.Xor.Imm(asm.R4, -1))
				g.emit(asm.And.Reg(asm.R4, asm.R2)) // ^x & y
				g.emit(asm.Xor.Reg(asm.R5, asm.R2))
				g.emit(asm.Xor.Imm(asm.R5, -1))
				g.emit(asm.And.Reg(asm.R5, asm.R0)) // ^(x ^ y) & diff
			} else {
				g.emit(asm.And.Reg(asm.R4, asm.R2)) // x & y
				g.emit(asm.Or.Reg(asm.R5, asm.R2))
				g.emit(asm.Mov.Reg(asm.R1, asm.R0))
				g.emit(asm.Xor.Imm(asm.R1, -1))
				g.emit(asm.And.Reg(asm.R5, asm.R1)) // (x | y) &^ sum
			}
			g.emit(asm.Or.Reg(asm.R4, asm.R5))
			g.emit(asm.RSh.Imm(asm.R4, 63))
		}
		g.emit(asm.StoreMem(asm.R10, dst.off, asm.R0, asm.DWord))
		g.emit(asm.StoreMem(asm.R10, dst.off+8, asm.R4, asm.DWord))
	}
}

// reverse compiles bits.Reverse and friends: the bits of a value in the
// other order. Neighbours change places, then pairs, then fours, and the
// byte swap instruction does the rest; a narrow value ends up at the top of
// the register and is moved down.
func reverse(width int32) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		g.reg(args[0], asm.R0)
		for _, step := range []struct {
			sh   int32
			mask int64
		}{{1, 0x5555555555555555}, {2, 0x3333333333333333}, {4, 0x0f0f0f0f0f0f0f0f}} {
			g.movImm(asm.R2, step.mask)
			g.emit(asm.Mov.Reg(asm.R1, asm.R0))
			g.emit(asm.RSh.Imm(asm.R1, step.sh))
			g.emit(asm.And.Reg(asm.R1, asm.R2))
			g.emit(asm.And.Reg(asm.R0, asm.R2))
			g.emit(asm.LSh.Imm(asm.R0, step.sh))
			g.emit(asm.Or.Reg(asm.R0, asm.R1))
		}
		g.emit(asm.HostTo(asm.BE, asm.R0, asm.DWord))
		if width < 64 {
			g.emit(asm.RSh.Imm(asm.R0, 64-width))
		}
		g.set(v, asm.R0)
	}
}

// mul compiles hi, lo := bits.Mul64(x, y), the 128 bit product. BPF
// multiplies into 64 bits, so the upper half is put together from the
// products of the 32 bit halves, as in Go's own version. For Mul32 the
// product fits a register.
func mul(width int32) intrinsic {
	return func(g *fgen, v *ssa.Call, args []ssa.Value) {
		dst := g.loc(v)
		g.reg(args[0], asm.R1)
		g.reg(args[1], asm.R2)
		g.emit(asm.Mov.Reg(asm.R0, asm.R1))
		g.emit(asm.Mul.Reg(asm.R0, asm.R2))
		if width == 32 {
			g.emit(asm.Mov.Reg(asm.R1, asm.R0))
			g.emit(asm.RSh.Imm(asm.R1, 32))
			g.emit(asm.Mov.Reg32(asm.R0, asm.R0))
			g.emit(asm.StoreMem(asm.R10, dst.off, asm.R1, asm.DWord))
			g.emit(asm.StoreMem(asm.R10, dst.off+8, asm.R0, asm.DWord))
			return
		}
		g.emit(asm.StoreMem(asm.R10, dst.off+8, asm.R0, asm.DWord))
		g.emit(asm.Mov.Reg32(asm.R3, asm.R1)) // x0
		g.emit(asm.RSh.Imm(asm.R1, 32))       // x1
		g.emit(asm.Mov.Reg32(asm.R4, asm.R2)) // y0
		g.emit(asm.RSh.Imm(asm.R2, 32))       // y1
		g.emit(asm.Mov.Reg(asm.R0, asm.R3))
		g.emit(asm.Mul.Reg(asm.R0, asm.R4)) // x0*y0
		g.emit(asm.RSh.Imm(asm.R0, 32))
		g.emit(asm.Mov.Reg(asm.R5, asm.R1))
		g.emit(asm.Mul.Reg(asm.R5, asm.R4)) // x1*y0
		g.emit(asm.Add.Reg(asm.R5, asm.R0)) // t
		g.emit(asm.Mov.Reg32(asm.R0, asm.R5))
		g.emit(asm.RSh.Imm(asm.R5, 32))
		g.emit(asm.Mul.Reg(asm.R3, asm.R2)) // x0*y1
		g.emit(asm.Add.Reg(asm.R0, asm.R3))
		g.emit(asm.RSh.Imm(asm.R0, 32))
		g.emit(asm.Mul.Reg(asm.R1, asm.R2)) // x1*y1
		g.emit(asm.Add.Reg(asm.R1, asm.R5))
		g.emit(asm.Add.Reg(asm.R1, asm.R0))
		g.emit(asm.StoreMem(asm.R10, dst.off, asm.R1, asm.DWord))
	}
}

func init() {
	// uint is 64 bits wide on the targets BPF runs on.
	for name, width := range map[string]int32{"": 64, "8": 8, "16": 16, "32": 32, "64": 64} {
		intrinsics["math/bits.OnesCount"+name] = onesCount
		intrinsics["math/bits.Len"+name] = bitsLen(width)
		intrinsics["math/bits.LeadingZeros"+name] = leadingZeros(width)
		intrinsics["math/bits.TrailingZeros"+name] = trailingZeros(width)
		intrinsics["math/bits.RotateLeft"+name] = rotateLeft(width)
		intrinsics["math/bits.Reverse"+name] = reverse(width)
		if width >= 32 {
			intrinsics["math/bits.Add"+name] = addCarry(width, false)
			intrinsics["math/bits.Sub"+name] = addCarry(width, true)
			intrinsics["math/bits.Mul"+name] = mul(width)
		}
	}
}
