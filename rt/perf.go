package rt

import (
	"errors"
	"fmt"
	"io"
	"syscall"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// perfEventAttr is the first, oldest part of the kernel's struct
// perf_event_attr, which is all a CPU clock event needs.
type perfEventAttr struct {
	Type       uint32
	Size       uint32
	Config     uint64
	Sample     uint64
	SampleType uint64
	ReadFormat uint64
	Flags      uint64
	Wakeup     uint32
	BPType     uint32
	Config1    uint64
}

const (
	perfTypeSoftware    = 1
	perfCountSWCPUClock = 0
	perfFlagFreq        = 1 << 10 // Sample is a frequency, not a period
	perfFlagFDCloexec   = 8

	perfEventIOCEnable = 0x2400
	perfEventIOCSetBPF = 0x40042408
)

type profile struct {
	links []link.Link
	fds   []int
}

func (p *profile) Close() error {
	for _, l := range p.links {
		l.Close()
	}
	for _, fd := range p.fds {
		syscall.Close(fd)
	}
	p.links, p.fds = nil, nil
	return nil
}

// AttachProfile runs a //bpf:perf_event program hz times a second on every
// CPU, whatever is running there, which is how a sampling profiler works.
// Close the result to stop.
func AttachProfile(prog *ebpf.Program, hz int) (io.Closer, error) {
	if hz <= 0 {
		return nil, fmt.Errorf("rt: sampling frequency %d must be positive", hz)
	}
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, err
	}
	attr := perfEventAttr{
		Type:   perfTypeSoftware,
		Config: perfCountSWCPUClock,
		Sample: uint64(hz),
		Flags:  perfFlagFreq,
	}
	attr.Size = uint32(unsafe.Sizeof(attr))

	p := &profile{}
	for cpu := 0; cpu < cpus; cpu++ {
		// pid -1 with a CPU: everything that runs on that CPU.
		fd, _, errno := syscall.Syscall6(syscall.SYS_PERF_EVENT_OPEN,
			uintptr(unsafe.Pointer(&attr)), ^uintptr(0), uintptr(cpu), ^uintptr(0), perfFlagFDCloexec, 0)
		if errno == syscall.ENODEV {
			continue // a possible CPU that is not online
		}
		if errno != 0 {
			p.Close()
			return nil, fmt.Errorf("rt: perf_event_open on CPU %d: %w", cpu, errno)
		}
		p.fds = append(p.fds, int(fd))

		l, err := link.AttachRawLink(link.RawLinkOptions{Target: int(fd), Program: prog, Attach: ebpf.AttachPerfEvent})
		if err == nil {
			p.links = append(p.links, l)
			continue
		}
		// Kernels before 5.15 attach with an ioctl instead of a link.
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, perfEventIOCSetBPF, uintptr(prog.FD())); errno != 0 {
			p.Close()
			return nil, fmt.Errorf("rt: attaching to the perf event on CPU %d: %w", cpu, errors.Join(err, errno))
		}
		syscall.Syscall(syscall.SYS_IOCTL, fd, perfEventIOCEnable, 0)
	}
	if len(p.fds) == 0 {
		return nil, errors.New("rt: no CPU to profile")
	}
	return p, nil
}
