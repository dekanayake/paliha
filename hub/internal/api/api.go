// Package api serves the agents' ingest endpoint, the read-only REST API,
// and the embedded dashboard.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"shield/hub/internal/analyze"
	"shield/hub/internal/attacks"
	"shield/hub/internal/auth"
	"shield/hub/internal/central"
	"shield/hub/internal/cluster"
	"shield/hub/internal/events"
	"shield/hub/internal/knowledge"
	"shield/hub/internal/metrics"
	"shield/hub/internal/profiles"
	"shield/hub/internal/quarantine"
	"shield/hub/internal/remediation"
	"shield/hub/internal/review"
	"shield/hub/internal/store"
	"shield/hub/internal/triage"
)

// maxBatch bounds one agent POST.
const maxBatch = 8 << 20

// Server wires the handlers.
type Server struct {
	Store    *store.Store
	Cluster  *cluster.Cluster
	Profiles *profiles.Manager
	Events   *events.Recorder
	Attacks  *attacks.Store // nil disables the attack recorder endpoints
	// Quarantine isolates pods; nil disables the endpoints.
	Quarantine *quarantine.Manager
	// Remediation tracks issues from detection to fix; nil disables it.
	Remediation *remediation.Tracker
	// Reviewer is the LLM profile reviewer; nil disables it.
	Reviewer *review.Reviewer
	// Triager is the LLM triage of observed violations; nil disables it.
	Triager *triage.Triager
	// Knowledge is the shield's knowledge base (served, and used to tag events).
	Knowledge *knowledge.Base
	// Central is set on the central hub: the latest snapshot per cluster.
	Central     *central.Receiver
	ClusterName string
	Web         fs.FS

	mu   sync.Mutex
	snap analyze.Snapshot
	at   time.Time
}

// snapshot caches the analysis for a few seconds; the dashboard calls several
// endpoints per refresh.
func (s *Server) snapshot() analyze.Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.at) > 3*time.Second {
		s.snap = analyze.Build(s.Cluster, s.Store, s.Profiles.ModesByWorkload(), time.Now().UTC())
		s.at = time.Now()
	}
	return s.snap
}

// Handler returns the hub's HTTP routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/observations", s.ingest)
	mux.HandleFunc("GET /api/v1/summary", func(w http.ResponseWriter, r *http.Request) { reply(w, s.snapshot().Summary) })
	mux.HandleFunc("GET /api/v1/workloads", func(w http.ResponseWriter, r *http.Request) { reply(w, s.snapshot().Workloads) })
	mux.HandleFunc("GET /api/v1/workloads/{ns}/{kind}/{name}", s.workload)
	mux.HandleFunc("GET /api/v1/risk", func(w http.ResponseWriter, r *http.Request) { reply(w, limit(s.snapshot().Risk(), r)) })
	mux.HandleFunc("GET /api/v1/cves", s.cves)
	mux.HandleFunc("GET /api/v1/nodes", func(w http.ResponseWriter, r *http.Request) { reply(w, s.snapshot().Nodes) })
	mux.HandleFunc("GET /api/v1/profiles", func(w http.ResponseWriter, r *http.Request) { reply(w, s.Profiles.Views()) })
	mux.HandleFunc("POST /api/v1/profiles/{ns}/{name}/mode", s.setMode)
	mux.HandleFunc("POST /api/v1/profiles/{ns}/{name}/exclude", s.exclude)
	mux.HandleFunc("POST /api/v1/profiles/{ns}/{name}/capture", s.setCapture)
	mux.HandleFunc("POST /api/v1/profiles/{ns}/{name}/decoys", s.setDecoys)
	mux.HandleFunc("POST /api/v1/profiles/{ns}/{name}/review", s.startReview)
	mux.HandleFunc("POST /api/v1/profiles/{ns}/{name}/recommendation", s.decideRecommendation)
	mux.HandleFunc("GET /api/v1/reviewer", s.reviewerInfo)
	mux.HandleFunc("GET /api/v1/reviews", s.listReviews)
	mux.HandleFunc("POST /api/v1/profiles/{ns}/{name}/triage", s.startTriage)
	mux.HandleFunc("POST /api/v1/profiles/{ns}/{name}/triage-action", s.decideTriageAction)
	mux.HandleFunc("GET /api/v1/triage", s.triageInfo)
	mux.HandleFunc("GET /api/v1/triages", s.listTriages)
	mux.HandleFunc("GET /api/v1/knowledge", s.knowledgeBase)
	mux.HandleFunc("POST /api/v1/killswitch", s.killSwitch)
	mux.HandleFunc("POST /api/v1/pods/{ns}/{pod}/quarantine", s.quarantine)
	mux.HandleFunc("POST /api/v1/pods/{ns}/{pod}/release", s.release)
	mux.HandleFunc("GET /api/v1/quarantined", s.quarantined)
	mux.HandleFunc("GET /api/v1/remediation", s.remediationView)
	mux.HandleFunc("GET /api/v1/violations", func(w http.ResponseWriter, r *http.Request) { reply(w, limit(s.Store.Violations(), r)) })
	mux.HandleFunc("GET /api/v1/clusters", s.clusters)
	mux.HandleFunc("GET /api/v1/clusters/{name}", s.clusterSnapshot)
	mux.HandleFunc("GET /api/v1/attacks", s.listAttacks)
	mux.HandleFunc("GET /api/v1/attacks/{ns}/{name}", s.getAttack)
	mux.HandleFunc("GET /api/v1/attacks/{ns}/{name}/testcase", s.attackTestCase)
	mux.Handle("GET /metrics", s.metricsHandler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	mux.Handle("GET /", http.FileServerFS(s.Web))
	return mux
}

func (s *Server) ingest(w http.ResponseWriter, r *http.Request) {
	var b store.Batch
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBatch)).Decode(&b); err != nil {
		http.Error(w, "bad batch: "+err.Error(), http.StatusBadRequest)
		return
	}
	if b.Node == "" {
		http.Error(w, "node is required", http.StatusBadRequest)
		return
	}
	for i := range b.Violations {
		v := &b.Violations[i]
		if len(v.Record) == 0 {
			continue
		}
		if s.Attacks != nil {
			if name, err := s.Attacks.Save(r.Context(), *v, v.Record); err != nil {
				slog.Warn("save AttackRecord", "err", err, "namespace", v.Namespace, "pod", v.Pod)
			} else {
				v.AttackRecord = name
			}
		}
		v.Record = nil // kept in the AttackRecord, not in memory
	}
	s.Store.Ingest(b, time.Now().UTC())
	metrics.Default.Inc("shield_hub_batches_total", "Agent batches received.")
	for _, v := range b.Violations {
		metrics.Default.Inc("shield_hub_violations_total", "Violations received from agents.", "action", v.Action, "kind", v.Kind, "namespace", v.Namespace)
		if v.AttackRecord != "" {
			metrics.Default.Inc("shield_hub_attack_records_total", "AttackRecords created.", "namespace", v.Namespace)
		}
	}
	if s.Remediation != nil && len(b.Violations) > 0 {
		s.Remediation.Violations(b.Violations, s.violationWorkload)
	}
	s.autoQuarantine(b.Violations)
	s.autoTriage(b.Violations)
	if s.Events != nil && len(b.Violations) > 0 {
		go s.Events.Record(context.WithoutCancel(r.Context()), b.Violations)
	}
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) workload(w http.ResponseWriter, r *http.Request) {
	wl := cluster.Workload{Namespace: r.PathValue("ns"), Kind: r.PathValue("kind"), Name: r.PathValue("name")}
	snap := s.snapshot()
	for _, v := range snap.Workloads {
		if v.Workload == wl {
			reply(w, struct {
				analyze.WorkloadView
				Findings []analyze.Finding `json:"findings"`
			}{v, snap.WorkloadFindings(wl)})
			return
		}
	}
	http.NotFound(w, r)
}

func (s *Server) cves(w http.ResponseWriter, r *http.Request) {
	all := s.snapshot().CVEs()
	q := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("q")))
	if q == "" {
		reply(w, limit(all, r))
		return
	}
	var out []analyze.CVEView
	for _, c := range all {
		if strings.Contains(strings.ToUpper(c.CVE), q) || strings.Contains(strings.ToUpper(strings.Join(c.Packages, " ")), q) {
			out = append(out, c)
		}
	}
	reply(w, limit(out, r))
}

func limit[T any](xs []T, r *http.Request) []T {
	n := 500
	if v := r.URL.Query().Get("limit"); v != "" {
		if m, err := strconv.Atoi(v); err == nil && m > 0 && m < n {
			n = m
		}
	}
	if len(xs) > n {
		return xs[:n]
	}
	if xs == nil {
		return []T{}
	}
	return xs
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

// setMode is the approval action. No authentication yet (Phase 4 adds SSO and
// roles): only people who can reach the hub service can call it.
func (s *Server) setMode(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode   string `json:"mode"`
		Canary *bool  `json:"canary"`
		Force  bool   `json:"force"` // skip the minimum learning time
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		http.Error(w, "bad body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.Profiles.SetMode(r.Context(), r.PathValue("ns"), r.PathValue("name"), body.Mode, body.Canary, body.Force, time.Now()); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = s.Profiles.Reconcile(r.Context(), time.Now())
	s.mu.Lock()
	s.at = time.Time{} // recompute the analysis on the next read
	s.mu.Unlock()
	detail := "mode → " + body.Mode
	if body.Canary != nil {
		detail += fmt.Sprintf(" (canary %v)", *body.Canary)
	}
	s.logProfile(r, detail)
	reply(w, map[string]string{"mode": body.Mode})
}

func (s *Server) setCapture(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Capture bool `json:"capture"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		http.Error(w, "bad body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.Profiles.SetCapture(r.Context(), r.PathValue("ns"), r.PathValue("name"), body.Capture); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.logProfile(r, fmt.Sprintf("attack recorder capture → %v", body.Capture))
	reply(w, map[string]bool{"capture": body.Capture})
}

func (s *Server) setDecoys(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Decoys         []string `json:"decoys"`
		AutoQuarantine bool     `json:"autoQuarantine"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&body); err != nil {
		http.Error(w, "bad body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.Profiles.SetDecoys(r.Context(), r.PathValue("ns"), r.PathValue("name"), body.Decoys, body.AutoQuarantine); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = s.Profiles.Reconcile(r.Context(), time.Now())
	s.logProfile(r, fmt.Sprintf("decoys → %v, quarantine on open %v", body.Decoys, body.AutoQuarantine))
	reply(w, body)
}

// autoQuarantine isolates pods that opened a decoy of a profile with
// autoQuarantine on.
func (s *Server) autoQuarantine(vs []store.Violation) {
	if s.Quarantine == nil {
		return
	}
	for _, v := range vs {
		if v.Action != "decoy-opened" || v.Pod == "" || !s.Profiles.AutoQuarantine(v.Profile) {
			continue
		}
		req := quarantine.Request{Reason: "decoy " + v.Path + " opened by " + v.Comm, By: "auto (" + v.Profile + ")"}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := s.Quarantine.Quarantine(ctx, v.Namespace, v.Pod, req, time.Now())
		cancel()
		if err != nil {
			slog.Warn("auto-quarantine", "err", err, "namespace", v.Namespace, "pod", v.Pod)
			continue
		}
		slog.Info("auto-quarantined pod", "namespace", v.Namespace, "pod", v.Pod, "reason", req.Reason)
		if s.Remediation != nil {
			s.Remediation.Action(s.Cluster.ParseOwner(v.Namespace, v.Owner, v.Pod), remediation.EvQuarantined,
				"pod "+v.Pod+" quarantined automatically: "+req.Reason, req.By, time.Now())
		}
		metrics.Default.Inc("shield_hub_quarantines_total", "Pods quarantined.", "trigger", "auto")
	}
}

func (s *Server) quarantine(w http.ResponseWriter, r *http.Request) {
	if s.Quarantine == nil {
		http.NotFound(w, r)
		return
	}
	var req quarantine.Request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, "bad body: "+err.Error(), http.StatusBadRequest)
		return
	}
	req.By = who(r)
	wl, known := s.podWorkload(r.PathValue("ns"), r.PathValue("pod")) // before the labels go
	if err := s.Quarantine.Quarantine(r.Context(), r.PathValue("ns"), r.PathValue("pod"), req, time.Now()); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	metrics.Default.Inc("shield_hub_quarantines_total", "Pods quarantined.", "trigger", "manual")
	if s.Remediation != nil && known {
		what := "quarantined"
		if req.Freeze {
			what = "quarantined and frozen"
		}
		s.Remediation.Action(wl, remediation.EvQuarantined, fmt.Sprintf("pod %s %s: %s", r.PathValue("pod"), what, req.Reason), req.By, time.Now())
	}
	reply(w, map[string]any{"quarantined": r.PathValue("pod"), "freeze": req.Freeze})
}

func (s *Server) release(w http.ResponseWriter, r *http.Request) {
	if s.Quarantine == nil {
		http.NotFound(w, r)
		return
	}
	wl, known := s.quarantinedWorkload(r.Context(), r.PathValue("ns"), r.PathValue("pod"))
	if err := s.Quarantine.Release(r.Context(), r.PathValue("ns"), r.PathValue("pod"), time.Now()); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if s.Remediation != nil && known {
		s.Remediation.Action(wl, remediation.EvReleased, "pod "+r.PathValue("pod")+" released from quarantine", who(r), time.Now())
	}
	reply(w, map[string]string{"released": r.PathValue("pod")})
}

func (s *Server) quarantined(w http.ResponseWriter, r *http.Request) {
	if s.Quarantine == nil {
		reply(w, []quarantine.Pod{})
		return
	}
	ps, err := s.Quarantine.List(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	reply(w, ps)
}

func (s *Server) killSwitch(w http.ResponseWriter, r *http.Request) {
	before := s.Profiles.Views()
	n, err := s.Profiles.KillSwitch(r.Context(), time.Now())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = s.Profiles.Reconcile(r.Context(), time.Now())
	if s.Remediation != nil {
		for _, v := range before {
			if v.Mode == "block" {
				s.Remediation.Action(v.Workload, remediation.EvProfile, "kill switch: block → watch", who(r), time.Now())
			}
		}
	}
	reply(w, map[string]int{"switchedToWatch": n})
}

func (s *Server) exclude(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Kind  string `json:"kind"`
		Value string `json:"value"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		http.Error(w, "bad body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.Profiles.Exclude(r.Context(), r.PathValue("ns"), r.PathValue("name"), body.Kind, body.Value); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = s.Profiles.Reconcile(r.Context(), time.Now())
	s.logProfile(r, "excluded "+body.Kind+":"+body.Value+" from the profile")
	reply(w, map[string]string{"excluded": body.Kind + ":" + body.Value})
}

// attackSummary is one row of the recorded-attacks table.
type attackSummary struct {
	Namespace string           `json:"namespace"`
	Name      string           `json:"name"`
	Created   time.Time        `json:"created"`
	Workload  cluster.Workload `json:"workload"`
	Pod       string           `json:"pod"`
	Violation store.Violation  `json:"violation"`
	Trigger   string           `json:"trigger"`
	Requests  int              `json:"requests"`
	Events    int              `json:"events"`
}

func (s *Server) listAttacks(w http.ResponseWriter, r *http.Request) {
	if s.Attacks == nil {
		reply(w, []attackSummary{})
		return
	}
	rs, err := s.Attacks.List(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	out := make([]attackSummary, 0, len(rs))
	for _, a := range rs {
		sum := attackSummary{Namespace: a.Namespace, Name: a.Name, Created: a.Created, Workload: a.Spec.Workload,
			Pod: a.Spec.Pod, Violation: a.Spec.Violation, Requests: len(a.Spec.Requests), Events: len(a.Spec.Events)}
		if t := a.Spec.Trigger; t >= 0 && t < len(a.Spec.Requests) {
			sum.Trigger = a.Spec.Requests[t].FirstLine()
		}
		out = append(out, sum)
	}
	reply(w, limit(out, r))
}

func (s *Server) getAttack(w http.ResponseWriter, r *http.Request) {
	if s.Attacks == nil {
		http.NotFound(w, r)
		return
	}
	a, err := s.Attacks.Get(r.Context(), r.PathValue("ns"), r.PathValue("name"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	reply(w, a)
}

func (s *Server) attackTestCase(w http.ResponseWriter, r *http.Request) {
	if s.Attacks == nil {
		http.NotFound(w, r)
		return
	}
	a, err := s.Attacks.Get(r.Context(), r.PathValue("ns"), r.PathValue("name"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	z, err := attacks.TestCase(a)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+a.Name+`.zip"`)
	_, _ = w.Write(z)
}

// metricsHandler serves Prometheus metrics; gauges come from the current
// analysis snapshot.
func (s *Server) metricsHandler() http.Handler {
	metrics.Default.OnScrape(func(set func(string, string, string, float64, ...string)) {
		snap := s.snapshot()
		type k struct{ status, sev string }
		n := map[k]int{}
		guarded := 0
		for _, f := range snap.Findings {
			n[k{string(f.Status), f.Severity}]++
			if f.Guarded {
				guarded++
			}
		}
		for key, c := range n {
			set("shield_hub_findings", "CVE findings by reachability status and severity.", "gauge", float64(c), "status", key.status, "severity", key.sev)
		}
		set("shield_hub_findings_guarded", "Reachable findings in workloads whose profile blocks.", "gauge", float64(guarded))
		set("shield_hub_nodes", "Nodes in the cluster.", "gauge", float64(snap.Summary.Nodes))
		set("shield_hub_nodes_with_agent", "Nodes whose agent sent a heartbeat recently.", "gauge", float64(snap.Summary.NodesWithAgent))
		set("shield_hub_workloads", "Workloads in the cluster.", "gauge", float64(snap.Summary.Workloads))
		modes := map[string]int{}
		for _, p := range s.Profiles.Views() {
			modes[p.Mode]++
		}
		for m, c := range modes {
			set("shield_hub_profiles", "BehaviorProfiles by mode.", "gauge", float64(c), "mode", m)
		}
	})
	return metrics.Default.Handler()
}

// clusters lists every cluster the central hub knows; a cluster hub lists
// only itself.
func (s *Server) clusters(w http.ResponseWriter, r *http.Request) {
	if s.Central != nil {
		reply(w, s.Central.List(2*time.Minute))
		return
	}
	snap := s.snapshot()
	top := snap.Risk()
	if len(top) > 5 {
		top = top[:5]
	}
	reply(w, []central.ClusterView{{Name: s.ClusterName, ReceivedAt: snap.Summary.GeneratedAt, Summary: snap.Summary, Top: top, Violations: len(s.Store.Violations())}})
}

func (s *Server) clusterSnapshot(w http.ResponseWriter, r *http.Request) {
	if s.Central == nil {
		http.Error(w, "not a central hub", http.StatusNotFound)
		return
	}
	x, ok := s.Central.Get(r.PathValue("name"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	reply(w, x)
}

func who(r *http.Request) string {
	if u, ok := auth.UserFrom(r.Context()); ok {
		return u.Email
	}
	return "api"
}

// logProfile records a profile change on its workload's timeline.
func (s *Server) logProfile(r *http.Request, detail string) {
	if s.Remediation == nil {
		return
	}
	for _, v := range s.Profiles.Views() {
		if v.Namespace == r.PathValue("ns") && v.Name == r.PathValue("name") {
			s.Remediation.Action(v.Workload, remediation.EvProfile, detail, who(r), time.Now())
			return
		}
	}
}

// podWorkload finds the workload a running pod belongs to.
func (s *Server) podWorkload(ns, pod string) (cluster.Workload, bool) {
	for _, p := range s.Cluster.Pods() {
		if p.Namespace == ns && p.Name == pod {
			return s.Cluster.WorkloadOf(p), true
		}
	}
	return cluster.Workload{}, false
}

// quarantinedWorkload finds the workload a quarantined pod came from, from
// its saved labels' owner or the pod name.
func (s *Server) quarantinedWorkload(ctx context.Context, ns, pod string) (cluster.Workload, bool) {
	ps, err := s.Quarantine.List(ctx)
	if err != nil {
		return cluster.Workload{}, false
	}
	for _, q := range ps {
		if q.Namespace == ns && q.Pod == pod {
			return s.Cluster.ParseOwner(ns, q.Owner, pod), true
		}
	}
	return cluster.Workload{}, false
}

func (s *Server) remediationView(w http.ResponseWriter, r *http.Request) {
	if s.Remediation == nil {
		reply(w, remediation.View{Summary: map[string]int{}, Workloads: []remediation.WorkloadView{}})
		return
	}
	reply(w, s.Remediation.View(r.URL.Query().Get("namespace")))
}

// RemediationTick compares the current analysis with tracked issues.
func (s *Server) RemediationTick(now time.Time) {
	if s.Remediation == nil {
		return
	}
	reports := s.Cluster.Reports()
	scanned := func(wl cluster.Workload, container, image string) bool {
		for _, r := range reports {
			if r.Workload == wl && r.Container == container && remediation.NormImage(r.Image) == remediation.NormImage(image) {
				return true
			}
		}
		return false
	}
	var pods []remediation.PodState
	for _, p := range s.Cluster.Pods() {
		ps := remediation.PodState{Workload: s.Cluster.WorkloadOf(p), Pod: p.Name, Statuses: map[string]remediation.ContainerState{}}
		for _, cs := range p.Status.ContainerStatuses {
			st := remediation.ContainerState{Restarts: cs.RestartCount}
			if t := cs.LastTerminationState.Terminated; t != nil {
				st.Reason, st.ExitCode = t.Reason, t.ExitCode
			}
			ps.Statuses[cs.Name] = st
		}
		pods = append(pods, ps)
	}
	s.Remediation.Update(s.snapshot(), scanned, pods, now)
}

// violationWorkload maps a violation to its workload; a quarantined pod has
// no owner any more, so its saved original owner is used.
func (s *Server) violationWorkload(ns, owner, pod string) cluster.Workload {
	if owner == "" {
		for _, p := range s.Cluster.Pods() {
			if p.Namespace == ns && p.Name == pod {
				if o := p.Annotations[quarantine.OrigOwnerAnn]; o != "" {
					owner = o
				}
				break
			}
		}
	}
	return s.Cluster.ParseOwner(ns, owner, pod)
}
