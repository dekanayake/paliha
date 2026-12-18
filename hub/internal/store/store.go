// Package store keeps what the node agents report: their heartbeats and the
// code each container was seen running or loading. Queries read memory;
// with a database attached (Attach) every batch is also written to
// Postgres and reloaded at start (Restore).
package store

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"time"
)

// Observation is the agent's wire type (see agent/internal/report).
type Observation struct {
	Namespace string    `json:"namespace"`
	Pod       string    `json:"pod"`
	PodUID    string    `json:"podUID"`
	Owner     string    `json:"owner,omitempty"`
	Container string    `json:"container"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
	Count     uint64    `json:"count"`
}

// Batch is one POST from an agent.
type Batch struct {
	Node         string          `json:"node"`
	Kernel       string          `json:"kernel"`
	AgentStart   time.Time       `json:"agentStart"`
	Features     map[string]bool `json:"features"`
	Observations []Observation   `json:"observations"`
	Violations   []Violation     `json:"violations,omitempty"`
}

// Violation is the agent's wire type: a program run outside a profile.
type Violation struct {
	Time      time.Time `json:"time"`
	Node      string    `json:"node"`
	Namespace string    `json:"namespace"`
	Pod       string    `json:"pod"`
	Owner     string    `json:"owner,omitempty"`
	Container string    `json:"container"`
	Profile   string    `json:"profile"`
	Mode      string    `json:"mode"`
	Action    string    `json:"action"`
	Kind      string    `json:"kind"`
	Path      string    `json:"path"`
	Comm      string    `json:"comm"`
	PID       uint32    `json:"pid"`
	// Record is the attack recorder's capture (events + redacted requests);
	// the API turns it into an AttackRecord and does not keep it here.
	Record json.RawMessage `json:"record,omitempty"`
	// AttackRecord names the AttackRecord made from this violation.
	AttackRecord string `json:"attackRecord,omitempty"`
}

// maxViolations kept in memory, newest last.
const maxViolations = 2000

// Agent is the latest heartbeat from one node.
type Agent struct {
	Node       string          `json:"node"`
	Kernel     string          `json:"kernel"`
	AgentStart time.Time       `json:"agentStart"`
	Features   map[string]bool `json:"features"`
	LastSeen   time.Time       `json:"lastSeen"`
}

type obsKey struct{ podUID, container, kind, name string }

// Store is safe for concurrent use.
type Store struct {
	mu     sync.RWMutex
	agents map[string]Agent
	obs    map[obsKey]Observation
	viol   []Violation
	db     *PG // optional
}

// Attach makes Ingest and Prune write through to db.
func (s *Store) Attach(db *PG) { s.db = db }

func New() *Store {
	return &Store{agents: map[string]Agent{}, obs: map[obsKey]Observation{}}
}

// Ingest records one agent batch.
func (s *Store) Ingest(b Batch, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.agents[b.Node] = Agent{Node: b.Node, Kernel: b.Kernel, AgentStart: b.AgentStart, Features: b.Features, LastSeen: now}
	for _, o := range b.Observations {
		// The agent sends running totals per key, so the newest copy wins.
		s.obs[obsKey{o.PodUID, o.Container, o.Kind, o.Name}] = o
	}
	s.viol = append(s.viol, b.Violations...)
	if n := len(s.viol); n > maxViolations {
		s.viol = s.viol[n-maxViolations:]
	}
	if s.db != nil {
		// Under the lock so batches reach the database in arrival order. A
		// failed write is logged; agents resend everything every few minutes.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.db.SaveBatch(ctx, b, now); err != nil {
			slog.Warn("write batch to postgres", "node", b.Node, "err", err)
		}
	}
}

// Prune drops observations of pods that no longer exist and were last seen
// before cutoff. Learning only needs recent behaviour of live workloads.
func (s *Store) Prune(alive map[string]bool, cutoff time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, o := range s.obs {
		if !alive[k.podUID] && o.LastSeen.Before(cutoff) {
			delete(s.obs, k)
			n++
		}
	}
	if s.db != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := s.db.Prune(ctx, alive, cutoff, 30*24*time.Hour); err != nil {
			slog.Warn("prune postgres", "err", err)
		}
	}
	return n
}

// Violations returns recorded violations, newest first.
func (s *Store) Violations() []Violation {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Violation, len(s.viol))
	for i, v := range s.viol {
		out[len(s.viol)-1-i] = v
	}
	return out
}

// Agents returns the latest heartbeat per node.
func (s *Store) Agents() map[string]Agent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]Agent, len(s.agents))
	for k, v := range s.agents {
		out[k] = v
	}
	return out
}

// Observations returns a copy of all observations.
func (s *Store) Observations() []Observation {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Observation, 0, len(s.obs))
	for _, o := range s.obs {
		out = append(out, o)
	}
	return out
}
