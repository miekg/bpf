// Package part is a library with errors of its own.
package part

import "errors"

var ErrEmpty = errors.New("empty")

// First gives the first byte of p.
func First(p []byte) (byte, error) {
	if len(p) == 0 {
		return 0, ErrEmpty
	}
	return p[0], nil
}

// A table and a counter: package-level variables of a library.
type pair struct {
	lo, hi uint8
}

var (
	weights = [8]uint16{3, 1, 4, 1, 5: 9, 7: 2}
	ranges  = [3]pair{{1, 2}, 2: {lo: 30, hi: 40}}
	calls   uint32
	step    = uint32(3)
)

// Weigh looks b up in the tables, and counts how often it is asked.
func Weigh(b byte) uint32 {
	calls += step
	r := ranges[b%3]
	return uint32(weights[b&7]) + uint32(r.lo)<<8 + uint32(r.hi)<<16 + calls&0xff<<24
}
