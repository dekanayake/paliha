//go:build linux

// Package loadprobe reports what each container loads, writes and connects
// to: the observations behind reachability and profile learning.
package loadprobe

//go:generate go tool bpf2go -tags linux -target bpfel -type load_event Loads ../../bpf/loads.bpf.c -- -I../../bpf -O2 -g -Wall

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"

	"shield/agent/internal/enforce"
)

// Event is one first-time observation by a cgroup. Kind and Name are what
// the hub stores; Name is "" when the event is not worth reporting.
type Event struct {
	CgroupID     uint64
	PID          uint32
	Kind         Kind
	Name         string
	CgroupName   string
	CgroupParent string
}

// Probe owns the programs and the ring buffer reader.
type Probe struct {
	objs   LoadsObjects
	links  []link.Link
	reader *ringbuf.Reader
}

// ErrClosed is returned by Read after Close.
var ErrClosed = ringbuf.ErrClosed

// Open loads and attaches the programs.
func Open() (*Probe, error) {
	p := &Probe{}
	if err := LoadLoadsObjects(&p.objs, nil); err != nil {
		return nil, fmt.Errorf("load bpf objects: %w", err)
	}
	for _, prog := range []*ebpf.Program{p.objs.OnMmapFile, p.objs.OnFileOpen, p.objs.OnConnect} {
		l, err := link.AttachTracing(link.TracingOptions{Program: prog})
		if err != nil {
			p.Close()
			return nil, fmt.Errorf("attach %v: %w", prog, err)
		}
		p.links = append(p.links, l)
	}
	rd, err := ringbuf.NewReader(p.objs.Loads)
	if err != nil {
		p.Close()
		return nil, fmt.Errorf("ring buffer reader: %w", err)
	}
	p.reader = rd
	return p, nil
}

// Read blocks until the next event.
func (p *Probe) Read() (Event, error) {
	rec, err := p.reader.Read()
	if err != nil {
		return Event{}, err
	}
	var raw LoadsLoadEvent
	if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &raw); err != nil {
		return Event{}, fmt.Errorf("decode event: %w", err)
	}
	ev := Event{
		CgroupID: raw.CgroupId, PID: raw.Pid,
		CgroupName: cString(raw.CgroupName[:]), CgroupParent: cString(raw.CgroupParent[:]),
	}
	ev.Kind, ev.Name = Describe(raw.Kind, cString(raw.Name[:]), cString(raw.Path[:]))
	if raw.Kind == 4 {
		ev.Kind, ev.Name = KindConnect, enforce.FormatAddr(raw.Family, raw.Port, raw.Addr)
	}
	return ev, nil
}

// Close detaches the programs and frees their maps.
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
