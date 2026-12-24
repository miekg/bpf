// Package lib is a library with a variable of its own, which a program
// cannot use.
package lib

var count uint64

// Count counts.
func Count() uint64 { count++; return count }

// Twice does not need the variable.
func Twice(x uint32) uint32 { return 2 * x }
