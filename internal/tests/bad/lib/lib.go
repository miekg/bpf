// Package lib is a library with a map of its own, which belongs in the
// program.
package lib

var seen = make(map[uint32]uint64, 16)

// Count counts.
func Count() uint64 { seen[0]++; return seen[0] }

// Twice does not need the map.
func Twice(x uint32) uint32 { return 2 * x }
