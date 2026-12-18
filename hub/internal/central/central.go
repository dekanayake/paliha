// Package central connects cluster hubs to a central hub. Each cluster hub
// pushes a snapshot of its analysis every interval over mutual TLS; the
// central hub keeps the latest one per cluster and the dashboard shows them
// side by side. The client certificate's common name must equal the cluster
// name in the URL, so one cluster cannot overwrite another's snapshot.
package central

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"sync"
	"time"

	"shield/hub/internal/analyze"
	"shield/hub/internal/store"
)

const (
	maxFindings   = 500
	maxViolations = 200
	maxBody       = 32 << 20
)

// Snapshot is what a cluster hub sends.
type Snapshot struct {
	Cluster     string                 `json:"cluster"`
	GeneratedAt time.Time              `json:"generatedAt"`
	Summary     analyze.Summary        `json:"summary"`
	Findings    []analyze.Finding      `json:"findings"` // most urgent first
	Workloads   []analyze.WorkloadView `json:"workloads"`
	Nodes       []analyze.NodeView     `json:"nodes"`
	Violations  []store.Violation      `json:"violations"` // newest first
}

// Build trims a local analysis into a snapshot.
func Build(cluster string, snap analyze.Snapshot, viol []store.Violation) Snapshot {
	f := snap.Risk()
	if len(f) > maxFindings {
		f = f[:maxFindings]
	}
	if len(viol) > maxViolations {
		viol = viol[:maxViolations]
	}
	return Snapshot{Cluster: cluster, GeneratedAt: snap.Summary.GeneratedAt, Summary: snap.Summary,
		Findings: f, Workloads: snap.Workloads, Nodes: snap.Nodes, Violations: viol}
}

// ---- cluster hub side ----

// Pusher sends snapshots to the central hub.
type Pusher struct {
	URL     string // https://central:8443
	Cluster string
	Client  *http.Client
}

// NewPusher builds an mTLS client from PEM files.
func NewPusher(url, cluster, caFile, certFile, keyFile string) (*Pusher, error) {
	ca, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("no certificates in %s", caFile)
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	return &Pusher{URL: url, Cluster: cluster, Client: &http.Client{Transport: tr, Timeout: 30 * time.Second}}, nil
}

func (p *Pusher) Push(ctx context.Context, s Snapshot) error {
	body, err := json.Marshal(s)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.URL+"/central/v1/clusters/"+p.Cluster+"/snapshot", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("central hub: %s: %s", resp.Status, bytes.TrimSpace(msg))
	}
	return nil
}

// ---- central hub side ----

// Received is the latest snapshot from one cluster.
type Received struct {
	Snapshot   Snapshot  `json:"snapshot"`
	ReceivedAt time.Time `json:"receivedAt"`
}

// Persister optionally stores snapshots (Postgres).
type Persister interface {
	SaveSnapshot(ctx context.Context, cluster string, at time.Time, body []byte) error
	LoadSnapshots(ctx context.Context) (map[string][]byte, map[string]time.Time, error)
}

// Receiver accepts snapshots over mTLS.
type Receiver struct {
	mu     sync.RWMutex
	latest map[string]Received
	db     Persister
}

var clusterName = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?$`)

// NewReceiver loads persisted snapshots when db is not nil.
func NewReceiver(ctx context.Context, db Persister) (*Receiver, error) {
	r := &Receiver{latest: map[string]Received{}, db: db}
	if db == nil {
		return r, nil
	}
	bodies, at, err := db.LoadSnapshots(ctx)
	if err != nil {
		return nil, err
	}
	for name, b := range bodies {
		var s Snapshot
		if json.Unmarshal(b, &s) == nil {
			r.latest[name] = Received{Snapshot: s, ReceivedAt: at[name]}
		}
	}
	return r, nil
}

// Handler serves POST /central/v1/clusters/{name}/snapshot. The TLS server
// in front of it must require and verify client certificates.
func (r *Receiver) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /central/v1/clusters/{name}/snapshot", func(w http.ResponseWriter, req *http.Request) {
		name := req.PathValue("name")
		if !clusterName.MatchString(name) {
			http.Error(w, "bad cluster name", http.StatusBadRequest)
			return
		}
		if req.TLS == nil || len(req.TLS.PeerCertificates) == 0 || req.TLS.PeerCertificates[0].Subject.CommonName != name {
			http.Error(w, "client certificate does not match cluster "+name, http.StatusForbidden)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxBody))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var s Snapshot
		if err := json.Unmarshal(body, &s); err != nil {
			http.Error(w, "bad snapshot: "+err.Error(), http.StatusBadRequest)
			return
		}
		s.Cluster = name
		now := time.Now().UTC()
		r.mu.Lock()
		r.latest[name] = Received{Snapshot: s, ReceivedAt: now}
		r.mu.Unlock()
		if r.db != nil {
			if err := r.db.SaveSnapshot(req.Context(), name, now, body); err != nil {
				http.Error(w, "store: "+err.Error(), http.StatusInternalServerError)
				return
			}
		}
		w.WriteHeader(http.StatusAccepted)
	})
	return mux
}

// Put records a snapshot directly (the central hub's own cluster).
func (r *Receiver) Put(s Snapshot) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.latest[s.Cluster] = Received{Snapshot: s, ReceivedAt: time.Now().UTC()}
}

// ClusterView is one row of GET /api/v1/clusters.
type ClusterView struct {
	Name       string            `json:"name"`
	ReceivedAt time.Time         `json:"receivedAt"`
	Stale      bool              `json:"stale"`
	Summary    analyze.Summary   `json:"summary"`
	Top        []analyze.Finding `json:"top"`
	Violations int               `json:"violations"`
}

// List returns every cluster, by name.
func (r *Receiver) List(staleAfter time.Duration) []ClusterView {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]ClusterView, 0, len(r.latest))
	for name, x := range r.latest {
		top := x.Snapshot.Findings
		if len(top) > 5 {
			top = top[:5]
		}
		out = append(out, ClusterView{Name: name, ReceivedAt: x.ReceivedAt, Stale: time.Since(x.ReceivedAt) > staleAfter,
			Summary: x.Snapshot.Summary, Top: top, Violations: len(x.Snapshot.Violations)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Get returns one cluster's latest snapshot.
func (r *Receiver) Get(name string) (Received, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	x, ok := r.latest[name]
	return x, ok
}

// ServerTLS returns a TLS config that requires client certificates signed
// by the CA in caFile.
func ServerTLS(caFile, certFile, keyFile string) (*tls.Config, error) {
	ca, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("no certificates in %s", caFile)
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: pool,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}, nil
}
