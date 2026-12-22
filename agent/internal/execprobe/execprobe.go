//go:build linux

// Package execprobe loads the exec tracing program and streams its events.
package execprobe

//go:generate go tool bpf2go -tags linux -target bpfel -type exec_event Exec ../../bpf/exec.bpf.c -- -I../../bpf -O2 -g -Wall

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// Event is one process execution seen by the kernel.
type Event struct {
	CgroupID uint64
	PID      uint32
	PPID     uint32
	UID      uint32
	Comm     string
	Filename string // as executed
	File     string // the file it led to; "" if unknown
	// Cgroup v2 directory name of the task and of its parent, read in the
	// kernel at exec time.
	CgroupName   string
	CgroupParent string
}

// Probe owns the loaded program, its attachment and the ring buffer reader.
type Probe struct {
	objs   ExecObjects
	links  []link.Link
	reader *ringbuf.Reader
}

// Open loads and attaches the program.
func Open() (*Probe, error) {
	// Kernels before 5.11 charge BPF memory to RLIMIT_MEMLOCK.
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock: %w", err)
	}
	p := &Probe{}
	if err := LoadExecObjects(&p.objs, nil); err != nil {
		return nil, fmt.Errorf("load bpf objects: %w", err)
	}
	for _, prog := range []*ebpf.Program{p.objs.OnExecOpen, p.objs.OnExecStart, p.objs.HandleExec} {
		l, err := link.AttachTracing(link.TracingOptions{Program: prog})
		if err != nil {
			p.Close()
			return nil, fmt.Errorf("attach %v: %w", prog, err)
		}
		p.links = append(p.links, l)
	}
	rd, err := ringbuf.NewReader(p.objs.Events)
	if err != nil {
		p.Close()
		return nil, fmt.Errorf("ring buffer reader: %w", err)
	}
	p.reader = rd
	return p, nil
}

// ErrClosed is returned by Read after Close.
var ErrClosed = ringbuf.ErrClosed

// Read blocks until the next event.
func (p *Probe) Read() (Event, error) {
	rec, err := p.reader.Read()
	if err != nil {
		return Event{}, err
	}
	var raw ExecExecEvent
	if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &raw); err != nil {
		return Event{}, fmt.Errorf("decode event: %w", err)
	}
	return Event{
		CgroupID: raw.CgroupId,
		PID:      raw.Pid,
		PPID:     raw.Ppid,
		UID:      raw.Uid,
		Comm:     cString(raw.Comm[:]),
		Filename: cString(raw.Filename[:]),
		File:     cString(raw.File[:]),

		CgroupName:   cString(raw.CgroupName[:]),
		CgroupParent: cString(raw.CgroupParent[:]),
	}, nil
}

// Close detaches the program and frees its maps.
func (p *Probe) Close() error {
	var errs []error
	if p.reader != nil {
		errs = append(errs, p.reader.Close())
	}
	for _, l := range p.links {
		errs = append(errs, l.Close())
	}
	errs = append(errs, p.objs.Close())
	return errors.Join(errs...)
}

func cString(b []uint8) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}
