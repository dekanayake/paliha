// Package podmap maps a cgroup ID from an eBPF event to the Kubernetes pod
// and container it belongs to.
//
// On cgroup v2 the cgroup ID that bpf_get_current_cgroup_id returns is the
// inode number of the cgroup's directory. The agent walks the node's cgroup
// tree, reads the pod UID and container ID from each directory name, and
// joins them with pods on this node from the Kubernetes API.
package podmap

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

// Info describes where an event came from. Empty Pod means a host process.
type Info struct {
	Namespace   string `json:"namespace,omitempty"`
	Pod         string `json:"pod,omitempty"`
	Container   string `json:"container,omitempty"`
	Owner       string `json:"owner,omitempty"`
	PodUID      string `json:"podUID,omitempty"`
	ContainerID string `json:"containerID,omitempty"`
}

type ids struct{ podUID, containerID string }

var (
	// systemd driver: kubepods-besteffort-pod1234_5678_....slice
	// cgroupfs driver: /kubepods/besteffort/pod1234-5678-...
	podRe = regexp.MustCompile(`pod([0-9a-fA-F]{8}[-_][0-9a-fA-F]{4}[-_][0-9a-fA-F]{4}[-_][0-9a-fA-F]{4}[-_][0-9a-fA-F]{12})`)
	// cri-containerd-<id>.scope, crio-<id>.scope, docker-<id>.scope or <id>
	ctrRe = regexp.MustCompile(`([0-9a-f]{64})(?:\.scope)?$`)
)

// minRescan limits how often a lookup miss triggers a walk of the cgroup tree.
const minRescan = time.Second

// Resolver answers cgroup ID → pod lookups.
type Resolver struct {
	root string

	mu       sync.RWMutex
	byInode  map[uint64]ids
	podDirs  map[string]string      // pod UID -> its cgroup directory, relative to root
	ctrDirs  map[string]string      // container ID -> its cgroup directory, relative to root
	pods     map[string]*corev1.Pod // by UID
	lastScan time.Time
	changed  chan struct{}
}

// Changed signals (coalesced) when pods on this node are added or updated.
func (r *Resolver) Changed() <-chan struct{} { return r.changed }

func (r *Resolver) notify() {
	select {
	case r.changed <- struct{}{}:
	default:
	}
}

// New returns a resolver that reads the cgroup tree mounted at root.
func New(root string) *Resolver {
	return &Resolver{root: root, byInode: map[uint64]ids{}, podDirs: map[string]string{}, ctrDirs: map[string]string{}, pods: map[string]*corev1.Pod{}, changed: make(chan struct{}, 1)}
}

// WatchPods keeps the pod table current for pods scheduled on nodeName.
func (r *Resolver) WatchPods(ctx context.Context, cs kubernetes.Interface, nodeName string) error {
	f := informers.NewSharedInformerFactoryWithOptions(cs, 0,
		informers.WithTweakListOptions(func(o *metav1.ListOptions) {
			o.FieldSelector = fields.OneTermEqualSelector("spec.nodeName", nodeName).String()
		}))
	inf := f.Core().V1().Pods().Informer()
	put := func(obj any) {
		if p, ok := obj.(*corev1.Pod); ok {
			r.mu.Lock()
			r.pods[string(p.UID)] = p
			r.mu.Unlock()
			r.notify()
		}
	}
	_, err := inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    put,
		UpdateFunc: func(_, obj any) { put(obj) },
		DeleteFunc: func(obj any) {
			if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
				obj = d.Obj
			}
			if p, ok := obj.(*corev1.Pod); ok {
				r.mu.Lock()
				delete(r.pods, string(p.UID))
				r.mu.Unlock()
			}
		},
	})
	if err != nil {
		return err
	}
	f.Start(ctx.Done())
	f.WaitForCacheSync(ctx.Done())
	return nil
}

// Scan rebuilds the inode table from the cgroup tree.
func (r *Resolver) Scan() error {
	table := map[uint64]ids{}
	dirs := map[string]string{}
	ctrs := map[string]string{}
	err := filepath.WalkDir(r.root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // cgroups vanish while we walk; skip them
		}
		if !d.IsDir() {
			return nil
		}
		m := podRe.FindStringSubmatch(path)
		if m == nil {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}
		id := ids{podUID: strings.ReplaceAll(m[1], "_", "-")}
		if c := ctrRe.FindStringSubmatch(filepath.Base(path)); c != nil {
			id.containerID = c[1]
			if rel, err := filepath.Rel(r.root, path); err == nil {
				ctrs[c[1]] = rel
			}
		} else if podRe.MatchString(filepath.Base(path)) {
			if rel, err := filepath.Rel(r.root, path); err == nil {
				dirs[id.podUID] = rel
			}
		} else {
			id.containerID = containerAbove(path) // a container's own sub-cgroup
		}
		table[st.Ino] = id
		return nil
	})
	r.mu.Lock()
	r.byInode = table
	r.podDirs = dirs
	r.ctrDirs = ctrs
	r.lastScan = time.Now()
	r.mu.Unlock()
	return err
}

// containerAbove returns the ID of the container whose cgroup holds path, or
// "" if there is none below the pod.
func containerAbove(path string) string {
	for dir := filepath.Dir(path); podRe.MatchString(dir); dir = filepath.Dir(dir) {
		if c := ctrRe.FindStringSubmatch(filepath.Base(dir)); c != nil {
			return c[1]
		}
	}
	return ""
}

// parseNames reads the pod UID and container ID from the names of a cgroup
// directory and its parent, as the kernel reports them at event time.
func parseNames(leaf, parent string) (ids, bool) {
	m := podRe.FindStringSubmatch(parent + "/" + leaf)
	if m == nil {
		return ids{}, false
	}
	id := ids{podUID: strings.ReplaceAll(m[1], "_", "-")}
	if c := ctrRe.FindStringSubmatch(leaf); c != nil {
		id.containerID = c[1]
	}
	return id, true
}

// Lookup returns the pod and container for an event. leaf and parent are the
// cgroup directory names the eBPF program read in the kernel; when they name
// a pod, no cgroup tree scan is needed. Otherwise (empty names, or a container
// that made its own sub-cgroups) it falls back to the inode table.
func (r *Resolver) Lookup(cgroupID uint64, leaf, parent string) Info {
	id, ok := parseNames(leaf, parent)
	if ok {
		r.mu.Lock()
		r.byInode[cgroupID] = id
		r.mu.Unlock()
	} else {
		r.mu.RLock()
		id, ok = r.byInode[cgroupID]
		stale := time.Since(r.lastScan) > minRescan
		r.mu.RUnlock()
		if !ok && stale {
			_ = r.Scan()
			r.mu.RLock()
			id, ok = r.byInode[cgroupID]
			r.mu.RUnlock()
		}
	}
	if !ok {
		return Info{}
	}
	return r.describe(id)
}

func (r *Resolver) describe(id ids) Info {
	info := Info{PodUID: id.podUID, ContainerID: id.containerID}
	r.mu.RLock()
	p := r.pods[id.podUID]
	r.mu.RUnlock()
	if p == nil {
		return info
	}
	info.Namespace, info.Pod = p.Namespace, p.Name
	if len(p.OwnerReferences) > 0 {
		info.Owner = p.OwnerReferences[0].Kind + "/" + p.OwnerReferences[0].Name
	}
	statuses := append(append([]corev1.ContainerStatus{}, p.Status.InitContainerStatuses...), p.Status.ContainerStatuses...)
	for _, cs := range statuses {
		if id.containerID != "" && strings.HasSuffix(cs.ContainerID, id.containerID) {
			info.Container = cs.Name
			break
		}
	}
	return info
}

// CgroupsOf returns the cgroup IDs of a pod and its containers, from the
// last Scan. The pod's own cgroup lets the kernel cover a container from its
// first exec, before the agent has seen the container's cgroup.
func (r *Resolver) CgroupsOf(podUID string) []uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []uint64
	for ino, id := range r.byInode {
		if id.podUID == podUID {
			out = append(out, ino)
		}
	}
	return out
}

// ContainersByCgroup returns the cgroup IDs CgroupsOf does, each with its
// container ID ("" for the pod's own cgroup).
func (r *Resolver) ContainersByCgroup(podUID string) map[uint64]string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := map[uint64]string{}
	for ino, id := range r.byInode {
		if id.podUID == podUID {
			out[ino] = id.containerID
		}
	}
	return out
}

// ContainerName returns the name of a pod's container by ID, once the pod
// status lists it.
func (r *Resolver) ContainerName(podUID, containerID string) string {
	r.mu.RLock()
	p := r.pods[podUID]
	r.mu.RUnlock()
	if p == nil || containerID == "" {
		return ""
	}
	return r.describe(ids{podUID: podUID, containerID: containerID}).Container
}

// ContainerAlive reports whether a container still has processes, from its
// cgroup (cgroup.events "populated"). Call it right after Scan: a running
// container's cgroup exists before it starts, so a container without one
// (not found, or already removed) is gone.
func (r *Resolver) ContainerAlive(containerID string) bool {
	r.mu.RLock()
	d, ok := r.ctrDirs[containerID]
	scanned := !r.lastScan.IsZero()
	r.mu.RUnlock()
	if !ok {
		return !scanned
	}
	b, err := os.ReadFile(filepath.Join(r.root, d, "cgroup.events"))
	if err != nil {
		return !os.IsNotExist(err) // cgroup removed: gone
	}
	return !strings.Contains(string(b), "populated 0")
}

// PodDir returns the absolute path of a pod's cgroup directory, from the
// last Scan, or "" if unknown.
func (r *Resolver) PodDir(podUID string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if d, ok := r.podDirs[podUID]; ok {
		return filepath.Join(r.root, d)
	}
	return ""
}

// Alive reports whether a pod UID is still on this node.
func (r *Resolver) Alive(podUID string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.pods[podUID]
	return ok
}

// Pods returns the pods on this node.
func (r *Resolver) Pods() []*corev1.Pod {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*corev1.Pod, 0, len(r.pods))
	for _, p := range r.pods {
		out = append(out, p)
	}
	return out
}
