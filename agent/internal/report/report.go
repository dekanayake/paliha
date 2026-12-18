// Package report aggregates what the agent observed per container and sends
// it to the hub. The wire types are shared with the hub (copied, not imported,
// to keep the two modules independent).
package report

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"shield/agent/internal/podmap"
	"shield/agent/internal/recorder"
)

// Observation is one code file a container was seen executing or loading.
type Observation struct {
	Namespace string `json:"namespace"`
	Pod       string `json:"pod"`
	PodUID    string `json:"podUID"`
	Owner     string `json:"owner,omitempty"`
	Container string `json:"container"`
	// ContainerID names the container until its name is known (a container's
	// first events come before the kubelet reports which ID is which name).
	ContainerID string    `json:"-"`
	Kind        string    `json:"kind"` // exec | lib | jar
	Name        string    `json:"name"` // full path for exec, file name otherwise
	FirstSeen   time.Time `json:"firstSeen"`
	LastSeen    time.Time `json:"lastSeen"`
	Count       uint64    `json:"count"`
}

// Batch is what the agent POSTs to the hub.
type Batch struct {
	Node         string          `json:"node"`
	Kernel       string          `json:"kernel"`
	AgentStart   time.Time       `json:"agentStart"`
	Features     map[string]bool `json:"features"`
	Observations []Observation   `json:"observations"`
	Violations   []Violation     `json:"violations,omitempty"`
}

// Violation is one program run outside a workload's BehaviorProfile.
type Violation struct {
	Time      time.Time `json:"time"`
	Node      string    `json:"node"`
	Namespace string    `json:"namespace"`
	Pod       string    `json:"pod"`
	Owner     string    `json:"owner,omitempty"`
	Container string    `json:"container"`
	Profile   string    `json:"profile"`
	Mode      string    `json:"mode"`
	Action    string    `json:"action"` // denied | would-deny
	Kind      string    `json:"kind"`   // exec | new-executable | connect | write
	Path      string    `json:"path"`   // program, file, or address:port
	Comm      string    `json:"comm"`
	PID       uint32    `json:"pid"`
	// Record is the pod's recent events and inbound requests (attack
	// recorder). Set on the first violation of a pod in a while, when its
	// profile has capture on; the hub turns it into an AttackRecord.
	Record *recorder.Record `json:"record,omitempty"`
}

type key struct{ podUID, container, kind, name string }

// Aggregator collects observations; Flush sends the ones that changed.
type Aggregator struct {
	// ContainerName maps a container ID to its name once the pod status
	// shows it; nil leaves unnamed observations as they are.
	ContainerName func(podUID, containerID string) string

	mu         sync.Mutex
	all        map[key]*Observation
	dirty      map[key]bool
	violations []Violation
}

// maxQueued bounds violations held while the hub is unreachable.
const maxQueued = 1000

// AddViolation queues a violation for the next flush.
func (a *Aggregator) AddViolation(v Violation) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.violations) >= maxQueued {
		a.violations = a.violations[1:]
	}
	a.violations = append(a.violations, v)
}

func NewAggregator() *Aggregator {
	return &Aggregator{all: map[key]*Observation{}, dirty: map[key]bool{}}
}

// Add records one observation for a pod container. Host processes are ignored.
func (a *Aggregator) Add(info podmap.Info, kind, name string, at time.Time) {
	if info.PodUID == "" || name == "" {
		return
	}
	k := key{info.PodUID, info.Container, kind, name}
	a.mu.Lock()
	defer a.mu.Unlock()
	o := a.all[k]
	if o == nil {
		o = &Observation{PodUID: info.PodUID, Container: info.Container, ContainerID: info.ContainerID, Kind: kind, Name: name, FirstSeen: at}
		a.all[k] = o
	}
	// The pod table may fill in after the first event; keep the newest names.
	if info.Pod != "" {
		o.Namespace, o.Pod, o.Owner = info.Namespace, info.Pod, info.Owner
	}
	o.LastSeen = at
	o.Count++
	a.dirty[k] = true
}

func (a *Aggregator) take(full bool) []Observation {
	a.mu.Lock()
	defer a.mu.Unlock()
	if full {
		// Resync everything, so a restarted hub (in-memory store) recovers.
		for k := range a.all {
			a.dirty[k] = true
		}
	}
	a.nameContainers()
	out := make([]Observation, 0, len(a.dirty))
	for k := range a.dirty {
		o := a.all[k]
		if o.Pod == "" { // unresolved pods wait for the next flush
			continue
		}
		if o.Container == "" && o.ContainerID != "" && time.Since(o.FirstSeen) < nameWait {
			continue // its name is probably about to appear in the pod status
		}
		out = append(out, *o)
		delete(a.dirty, k)
	}
	return out
}

// nameWait is how long an observation of an unnamed container is held back
// waiting for its name; after that it is sent without one.
const nameWait = 30 * time.Second

// nameContainers moves observations of containers whose name is now known
// under that name. Called with a.mu held.
func (a *Aggregator) nameContainers() {
	if a.ContainerName == nil {
		return
	}
	for k, o := range a.all {
		if k.container != "" || o.ContainerID == "" {
			continue
		}
		name := a.ContainerName(k.podUID, o.ContainerID)
		if name == "" {
			continue
		}
		nk := key{k.podUID, name, k.kind, k.name}
		if n := a.all[nk]; n != nil {
			n.Count += o.Count
			if o.FirstSeen.Before(n.FirstSeen) {
				n.FirstSeen = o.FirstSeen
			}
			if o.LastSeen.After(n.LastSeen) {
				n.LastSeen = o.LastSeen
			}
		} else {
			o.Container = name
			a.all[nk] = o
		}
		a.dirty[nk] = true
		delete(a.all, k)
		delete(a.dirty, k)
	}
}

func (a *Aggregator) requeue(obs []Observation, vs []Violation) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.violations = append(vs, a.violations...)
	for _, o := range obs {
		a.dirty[key{o.PodUID, o.Container, o.Kind, o.Name}] = true
	}
}

// Prune forgets observations of pods that are gone and already delivered,
// so the agent's memory does not grow with every pod ever scheduled.
func (a *Aggregator) Prune(alive func(podUID string) bool) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for k := range a.all {
		if !a.dirty[k] && !alive(k.podUID) {
			delete(a.all, k)
			n++
		}
	}
	return n
}

// Sender posts batches to the hub.
type Sender struct {
	URL    string
	Token  string // hub's agent token; sent as a bearer token when set
	Client *http.Client
}

// Flush sends changed observations (all of them when full) plus a
// heartbeat. On failure the observations are kept for the next attempt.
func (a *Aggregator) Flush(ctx context.Context, s Sender, b Batch, full bool) error {
	b.Observations = a.take(full)
	a.mu.Lock()
	b.Violations, a.violations = a.violations, nil
	a.mu.Unlock()
	body, err := json.Marshal(b)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL+"/api/v1/observations", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if s.Token != "" {
		req.Header.Set("Authorization", "Bearer "+s.Token)
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		a.requeue(b.Observations, b.Violations)
		return err
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		a.requeue(b.Observations, b.Violations)
		return fmt.Errorf("hub returned %s", resp.Status)
	}
	return nil
}
