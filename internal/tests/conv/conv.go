// Package conv exercises errors and package strconv. The test runs Run both
// in the kernel and as plain Go and compares the results: the numbers, and
// whether there was an error.
package conv

import (
	"errors"
	"strconv"

	"github.com/miekg/bpf"
)

func mix(h, v uint64) uint64 {
	h ^= v
	h *= 0x100000001b3
	return h
}

func b2u(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

// port parses a port number: an error of strconv is passed on, and one is
// made here.
func port(s string) (uint16, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, errors.New("port 0")
	}
	return uint16(n), nil
}

// check has an error as its only result.
func check(n int) error {
	if n%3 == 0 {
		return errors.New("a multiple of three")
	}
	return nil
}

//bpf:xdp
func Run(ctx *bpf.XDP) uint32 {
	pkt := ctx.Packet()
	if len(pkt) < 64 {
		return 1
	}
	s := string(pkt[8 : 8+int(pkt[0])&31])
	h := uint64(len(s))

	n, err := strconv.Atoi(s)
	h = mix(h, uint64(n)^b2u(err != nil)<<1)
	if err == nil {
		h = mix(h, b2u(check(n) == nil))
	}
	i8, err := strconv.ParseInt(s, 10, 8)
	h = mix(h, uint64(i8)^b2u(err != nil)<<1)
	i32, err := strconv.ParseInt(s, 16, 32)
	h = mix(h, uint64(i32)^b2u(err == nil)<<1)
	i64, err := strconv.ParseInt(s, 2, 64)
	h = mix(h, uint64(i64)^b2u(err != nil)<<1)
	o, err := strconv.ParseInt(s, 8, 0)
	h = mix(h, uint64(o)^b2u(err != nil)<<1)

	u, err := strconv.ParseUint(s, 10, 64)
	h = mix(h, u^b2u(err != nil)<<1)
	u, err = strconv.ParseUint(s, 16, 64)
	h = mix(h, u^b2u(err != nil)<<1)
	u, err = strconv.ParseUint(s, 36, 12)
	h = mix(h, u^b2u(err != nil)<<1)
	if u, err := strconv.ParseUint(s, 10, 1); err == nil {
		h = mix(h, u+7)
	}

	p, err := port(s)
	if err != nil {
		h = mix(h, 11)
	}
	h = mix(h, uint64(p))
	var last error
	if pkt[1]&1 != 0 {
		last = err
	}
	h = mix(h, b2u(last == nil)^b2u(last != err)<<1)

	// Text that is known when the program is compiled.
	k, err := strconv.Atoi("-42")
	e, err2 := strconv.Atoi("")
	h = mix(h, uint64(k)^uint64(e)<<8^b2u(err == nil)^b2u(err2 != nil)<<1)
	return uint32(h) ^ uint32(h>>32) | 2
}
