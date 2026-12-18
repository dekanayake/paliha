//go:build linux

package funcprobe

//go:generate go tool bpf2go -tags linux -target bpfel -type func_event Funcs ../../bpf/funcs.bpf.c -- -I../../bpf -O2 -g -Wall

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	corev1 "k8s.io/api/core/v1"
)

// Event is the first call of one site by one cgroup.
type Event struct {
	CgroupID     uint64
	PID          uint32
	Name         string
	CgroupName   string
	CgroupParent string
}

// ErrClosed is returned by Read after Close.
var ErrClosed = ringbuf.ErrClosed

// fileKey identifies a file across containers: the same image layer file
// has the same inode in every container, and a uprobe is set on the inode,
// so one attachment covers them all.
type fileKey struct {
	ino  uint64
	size int64
	site int
}

type attachment struct {
	link       link.Link
	containers map[string]bool
}

// objects holds the maps and the one program used: on_call_multi when the
// kernel has uprobe_multi links, else on_call.
type objects struct {
	FuncsMaps
	OnCall *ebpf.Program `ebpf:"on_call"`
}

func (o *objects) Close() error { return errors.Join(o.FuncsMaps.Close(), o.OnCall.Close()) }

// Probe attaches the uprobe program to sites in running containers.
type Probe struct {
	// Alive, when set, says whether a container still has processes; Sync
	// trusts it over the pod status (see Sync).
	Alive func(containerID string) bool

	objs     objects
	multi    bool // attach with uprobe_multi links
	reader   *ringbuf.Reader
	sites    []Site
	taskRoot string // containerd task dir: <taskRoot>/<container id>/rootfs

	mu       sync.Mutex
	attached map[fileKey]*attachment
}

// Open loads the program. taskRoot is containerd's per-namespace task
// directory as mounted in the agent, e.g.
// /host/containerd-tasks/k8s.io.
func Open(sites []Site, taskRoot string) (*Probe, error) {
	p := &Probe{sites: sites, taskRoot: taskRoot, attached: map[fileKey]*attachment{}}
	spec, err := LoadFuncs()
	if err != nil {
		return nil, err
	}
	p.multi = features.HaveBPFLinkUprobeMulti() == nil
	if p.multi {
		spec.Programs["on_call"] = spec.Programs["on_call_multi"]
	}
	delete(spec.Programs, "on_call_multi")
	if err := spec.LoadAndAssign(&p.objs, nil); err != nil {
		return nil, fmt.Errorf("load bpf objects: %w", err)
	}
	rd, err := ringbuf.NewReader(p.objs.Calls)
	if err != nil {
		p.objs.Close()
		return nil, fmt.Errorf("ring buffer reader: %w", err)
	}
	p.reader = rd
	return p, nil
}

// Sync attaches to sites in running containers of the given pods and drops
// attachments whose containers are all gone. It returns per-site errors
// (missing symbol, unreadable file) without stopping.
func (p *Probe) Sync(pods []*corev1.Pod) []error {
	p.mu.Lock()
	defer p.mu.Unlock()
	var errs []error
	live := map[string]bool{}
	for _, pod := range pods {
		for _, cs := range pod.Status.ContainerStatuses {
			if cs.State.Running == nil || cs.ContainerID == "" {
				continue
			}
			id := ContainerID(cs.ContainerID)
			// The pod status lags: a crashed container stays "running" until
			// containerd has cleaned it up, and containerd cannot unmount its
			// root filesystem while our uprobe holds a file in it. Ask the
			// kernel instead, or the two wait for each other forever.
			if p.Alive != nil && !p.Alive(id) {
				continue
			}
			live[id] = true
			for i, s := range p.sites {
				if s.Image != "" && !strings.Contains(cs.Image, s.Image) {
					continue
				}
				if err := p.attach(i, id); err != nil {
					errs = append(errs, fmt.Errorf("%s/%s %s: %w", pod.Namespace, pod.Name, s.Name(), err))
				}
			}
		}
	}
	for k, a := range p.attached {
		for id := range a.containers {
			if !live[id] {
				delete(a.containers, id)
			}
		}
		if len(a.containers) == 0 {
			a.link.Close()
			delete(p.attached, k)
		}
	}
	return errs
}

func (p *Probe) attach(site int, containerID string) error {
	file := filepath.Join(p.taskRoot, containerID, "rootfs", p.sites[site].Path)
	var st syscall.Stat_t
	if err := syscall.Stat(file, &st); err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil // this image does not have the file
		}
		return err
	}
	k := fileKey{ino: st.Ino, size: st.Size, site: site}
	if a := p.attached[k]; a != nil {
		a.containers[containerID] = true
		return nil
	}
	ex, err := link.OpenExecutable(file)
	if err != nil {
		return err
	}
	var l link.Link
	if p.multi {
		l, err = ex.UprobeMulti([]string{p.sites[site].Symbol}, p.objs.OnCall, &link.UprobeMultiOptions{Cookies: []uint64{uint64(site)}})
	} else {
		l, err = ex.Uprobe(p.sites[site].Symbol, p.objs.OnCall, &link.UprobeOptions{Cookie: uint64(site)})
	}
	if err != nil {
		return err
	}
	p.attached[k] = &attachment{link: l, containers: map[string]bool{containerID: true}}
	return nil
}

// Multi reports whether uprobe_multi links are used.
func (p *Probe) Multi() bool { return p.multi }

// Attached returns how many uprobes are set.
func (p *Probe) Attached() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.attached)
}

// Read blocks until the next event.
func (p *Probe) Read() (Event, error) {
	rec, err := p.reader.Read()
	if err != nil {
		return Event{}, err
	}
	var raw FuncsFuncEvent
	if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &raw); err != nil {
		return Event{}, fmt.Errorf("decode event: %w", err)
	}
	ev := Event{CgroupID: raw.CgroupId, PID: raw.Pid, CgroupName: cString(raw.CgroupName[:]), CgroupParent: cString(raw.CgroupParent[:])}
	if raw.Cookie < uint64(len(p.sites)) {
		ev.Name = p.sites[raw.Cookie].Name()
	}
	return ev, nil
}

// Close detaches everything.
func (p *Probe) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	errs := []error{p.reader.Close()}
	for k, a := range p.attached {
		errs = append(errs, a.link.Close())
		delete(p.attached, k)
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
