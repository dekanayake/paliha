//go:build linux

// Package capture loads the inbound-request capture programs and keeps the
// set of opted-in cgroups.
package capture

//go:generate go tool bpf2go -tags linux -target bpfel -type capture_event Capture ../../bpf/capture.bpf.c -- -I../../bpf -O2 -g -Wall

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

// Chunk is one socket read by a captured container.
type Chunk struct {
	CgroupID     uint64
	PID, FD      uint32
	Time         time.Time
	Data         []byte
	CgroupName   string
	CgroupParent string
}

var ErrClosed = ringbuf.ErrClosed

type Probe struct {
	objs   CaptureObjects
	links  []link.Link
	reader *ringbuf.Reader
	mu     sync.Mutex
	set    map[uint64]bool
	boot   time.Time // wall clock at boot, to convert ts_ns
}

func Open() (*Probe, error) {
	p := &Probe{set: map[uint64]bool{}}
	if err := LoadCaptureObjects(&p.objs, nil); err != nil {
		return nil, fmt.Errorf("load bpf objects: %w", err)
	}
	for _, prog := range []*ebpf.Program{p.objs.OnRead, p.objs.OnRecvfrom} {
		l, err := link.AttachTracing(link.TracingOptions{Program: prog})
		if err != nil {
			p.Close()
			return nil, fmt.Errorf("attach %v: %w", prog, err)
		}
		p.links = append(p.links, l)
	}
	rd, err := ringbuf.NewReader(p.objs.Captures)
	if err != nil {
		p.Close()
		return nil, err
	}
	p.reader = rd
	p.boot = bootTime()
	return p, nil
}

// SetCgroups makes the kernel capture exactly these cgroups.
func (p *Probe) SetCgroups(ids map[uint64]bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	one := uint8(1)
	var errs []error
	for id := range ids {
		if !p.set[id] {
			errs = append(errs, p.objs.CaptureCgroups.Put(id, one))
		}
	}
	for id := range p.set {
		if !ids[id] {
			if err := p.objs.CaptureCgroups.Delete(id); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				errs = append(errs, err)
			}
		}
	}
	p.set = map[uint64]bool{}
	for id := range ids {
		p.set[id] = true
	}
	return errors.Join(errs...)
}

func (p *Probe) Read() (Chunk, error) {
	rec, err := p.reader.Read()
	if err != nil {
		return Chunk{}, err
	}
	var raw CaptureCaptureEvent
	if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &raw); err != nil {
		return Chunk{}, fmt.Errorf("decode: %w", err)
	}
	n := min(int(raw.Len), len(raw.Data))
	return Chunk{
		CgroupID: raw.CgroupId, PID: raw.Pid, FD: raw.Fd,
		Time:       p.boot.Add(time.Duration(raw.TsNs)),
		Data:       append([]byte(nil), raw.Data[:n]...),
		CgroupName: cString(raw.CgroupName[:]), CgroupParent: cString(raw.CgroupParent[:]),
	}, nil
}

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
