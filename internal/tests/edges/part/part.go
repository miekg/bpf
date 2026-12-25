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
