//go:build linux

// Package enforce loads the BPF LSM programs (exec, connect, write rules)
// and keeps their maps in step with the desired policy.
package enforce

//go:generate go tool bpf2go -tags linux -target bpfel -type violation -type policy -type allow_key Enforce ../../bpf/enforce.bpf.c -- -I../../bpf -O2 -g -Wall

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

// Policy for one cgroup (a container, or a pod as fallback).
type Policy struct {
	ProfileID uint32
	Mode      uint32
	StartSec  int64 // container start; program files changed later count as new
	Decoys    bool  // the profile has decoy files: check every open
}

// QuarantineID is the kernel profile ID of quarantined pods. No allowlist
// entry carries it, so in block mode everything checkable is refused.
const QuarantineID uint32 = 0

// policyDecoys is POLICY_DECOYS in enforce.bpf.c.
const policyDecoys = 1

// Desired is the full kernel state the agent wants.
type Desired struct {
	Cgroups map[uint64]Policy
	Exec    map[AllowKey]bool
	// ExecFile holds "name -> file" pairs and, for each name with a pair,
	// "name -> " (see AddExecFile).
	ExecFile map[AllowKey]bool
	Connect  map[AllowKey]bool
	Write    map[AllowKey]bool
	Decoys   map[AllowKey]bool // full paths
}

// NewDesired returns an empty state.
func NewDesired() Desired {
	return Desired{Cgroups: map[uint64]Policy{}, Exec: map[AllowKey]bool{}, ExecFile: map[AllowKey]bool{}, Connect: map[AllowKey]bool{}, Write: map[AllowKey]bool{}, Decoys: map[AllowKey]bool{}}
}

// Violation kinds, as enum kind in enforce.bpf.c.
const (
	KindExec     = 1
	KindConnect  = 2
	KindWrite    = 3
	KindNewFile  = 4
	KindDecoy    = 5
	KindExecFile = 6
)

// KindName names a violation kind.
func KindName(k uint32) string {
	switch k {
	case KindExec:
		return "exec"
	case KindConnect:
		return "connect"
	case KindWrite:
		return "write"
	case KindNewFile:
		return "new-executable"
	case KindDecoy:
		return "decoy"
	case KindExecFile:
		return "execFile"
	}
	return "unknown"
}

// Violation is one action outside a profile.
type Violation struct {
	CgroupID     uint64
	PID          uint32
	ProfileID    uint32
	Mode         uint32
	Denied       bool
	Kind         uint32
	Target       string // program path, file path, or address:port
	Comm         string
	CgroupName   string
	CgroupParent string
}

// Probe owns the LSM programs and their maps.
type Probe struct {
	objs   EnforceObjects
	links  []link.Link
	reader *ringbuf.Reader

	mu  sync.Mutex
	cur Desired
}

// ErrClosed is returned by Read after Close.
var ErrClosed = ringbuf.ErrClosed

// Open loads and attaches the programs. It fails where the BPF LSM is off.
func Open() (*Probe, error) {
	p := &Probe{cur: NewDesired()}
	if err := LoadEnforceObjects(&p.objs, nil); err != nil {
		return nil, fmt.Errorf("load bpf objects: %w", err)
	}
	for _, prog := range []*ebpf.Program{p.objs.EnforceExec, p.objs.EnforceConnect, p.objs.EnforceWrite} {
		l, err := link.AttachLSM(link.LSMOptions{Program: prog})
		if err != nil {
			p.Close()
			return nil, fmt.Errorf("attach %v (is the BPF LSM enabled?): %w", prog, err)
		}
		p.links = append(p.links, l)
	}
	var err error
	if p.reader, err = ringbuf.NewReader(p.objs.Violations); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

// Apply makes the kernel maps equal to d. Allowlists are filled before
// cgroups are switched on, so a pod never enforces a half-loaded profile.
func (p *Probe) Apply(d Desired) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	var errs []error
	syncAllow := func(m *ebpf.Map, want, have map[AllowKey]bool, adds bool) {
		one := uint8(1)
		for k := range want {
			if adds && !have[k] {
				if err := m.Put(EnforceAllowKey{ProfileId: k.ProfileID, Hash: k.Hash}, one); err != nil {
					errs = append(errs, err)
					continue
				}
				have[k] = true
			}
		}
		if !adds {
			for k := range have {
				if !want[k] {
					if err := m.Delete(EnforceAllowKey{ProfileId: k.ProfileID, Hash: k.Hash}); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
						errs = append(errs, err)
					}
					delete(have, k)
				}
			}
		}
	}
	syncAllow(p.objs.AllowedExec, d.Exec, p.cur.Exec, true)
	syncAllow(p.objs.AllowedExecFile, d.ExecFile, p.cur.ExecFile, true)
	syncAllow(p.objs.AllowedConnect, d.Connect, p.cur.Connect, true)
	syncAllow(p.objs.AllowedWrite, d.Write, p.cur.Write, true)
	syncAllow(p.objs.Decoys, d.Decoys, p.cur.Decoys, true)

	for cg, pol := range d.Cgroups {
		if cur, ok := p.cur.Cgroups[cg]; !ok || cur != pol {
			v := EnforcePolicy{ProfileId: pol.ProfileID, Mode: pol.Mode, StartSec: pol.StartSec}
			if pol.Decoys {
				v.Flags = policyDecoys
			}
			if err := p.objs.CgroupPolicy.Put(cg, v); err != nil {
				errs = append(errs, err)
				continue
			}
			p.cur.Cgroups[cg] = pol
		}
	}
	for cg := range p.cur.Cgroups {
		if _, ok := d.Cgroups[cg]; !ok {
			if err := p.objs.CgroupPolicy.Delete(cg); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				errs = append(errs, err)
			}
			delete(p.cur.Cgroups, cg)
		}
	}

	syncAllow(p.objs.AllowedExec, d.Exec, p.cur.Exec, false)
	syncAllow(p.objs.AllowedExecFile, d.ExecFile, p.cur.ExecFile, false)
	syncAllow(p.objs.AllowedConnect, d.Connect, p.cur.Connect, false)
	syncAllow(p.objs.AllowedWrite, d.Write, p.cur.Write, false)
	syncAllow(p.objs.Decoys, d.Decoys, p.cur.Decoys, false)
	return errors.Join(errs...)
}

// Read blocks until the next violation.
func (p *Probe) Read() (Violation, error) {
	rec, err := p.reader.Read()
	if err != nil {
		return Violation{}, err
	}
	var raw EnforceViolation
	if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &raw); err != nil {
		return Violation{}, err
	}
	v := Violation{
		CgroupID: raw.CgroupId, PID: raw.Pid, ProfileID: raw.ProfileId, Mode: raw.Mode,
		Denied: raw.Denied == 1, Kind: raw.Kind, Comm: cString(raw.Comm[:]),
		CgroupName: cString(raw.CgroupName[:]), CgroupParent: cString(raw.CgroupParent[:]),
	}
	if raw.Kind == KindConnect {
		v.Target = FormatAddr(raw.Family, raw.Port, raw.Addr)
	} else {
		v.Target = cString(raw.Path[:])
	}
	if raw.Kind == KindExecFile {
		v.Target = ExecFile(v.Target, cString(raw.File[:]))
	}
	return v, nil
}

// Close detaches the programs; enforcement stops.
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
