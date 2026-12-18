package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"shield/hub/internal/metrics"
	"shield/hub/internal/profiles"
	"shield/hub/internal/quarantine"
	"shield/hub/internal/remediation"
	"shield/hub/internal/store"
	"shield/hub/internal/triage"
)

// triageWindow is how far back a triage looks at violations.
const triageWindow = 24 * time.Hour

func (s *Server) knowledgeBase(w http.ResponseWriter, r *http.Request) {
	if s.Knowledge == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(s.Knowledge.JSON())
}

func (s *Server) triageInfo(w http.ResponseWriter, r *http.Request) {
	if s.Triager == nil {
		reply(w, map[string]any{"enabled": false})
		return
	}
	reply(w, map[string]any{"enabled": true, "model": s.Triager.LLM.Model, "auto": s.Triager.Auto,
		"knowledgeVersion": s.Triager.KB.Version, "redactIPs": s.Triager.RedactIPs})
}

func (s *Server) listTriages(w http.ResponseWriter, r *http.Request) {
	if s.Triager == nil {
		reply(w, []triage.Triage{})
		return
	}
	reply(w, limit(s.Triager.List(r.URL.Query().Get("namespace"), r.URL.Query().Get("name")), r))
}

func (s *Server) startTriage(w http.ResponseWriter, r *http.Request) {
	if s.Triager == nil {
		http.Error(w, "AI triage is not configured (set ANTHROPIC_API_KEY on the hub)", http.StatusServiceUnavailable)
		return
	}
	p, ok := s.profileView(r.PathValue("ns"), r.PathValue("name"))
	if !ok {
		http.Error(w, "profile not found", http.StatusNotFound)
		return
	}
	in := s.triageInput(r.Context(), p, time.Now())
	if len(in.Events) == 0 && len(in.Attacks) == 0 {
		http.Error(w, "nothing to triage: no violations in the last 24 hours", http.StatusBadRequest)
		return
	}
	tr, err := s.Triager.Start(in, who(r), time.Now())
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	reply(w, tr) // status "running"; poll GET /api/v1/triages
}

// autoTriage starts triages for profiles that just reported violations
// (when auto triage is on; the triager applies cooldown and hourly cap).
func (s *Server) autoTriage(vs []store.Violation) {
	if s.Triager == nil || !s.Triager.Auto {
		return
	}
	seen := map[string]bool{}
	for _, v := range vs {
		if v.Profile == "" || seen[v.Profile] {
			continue
		}
		seen[v.Profile] = true
		ns, name, ok := strings.Cut(v.Profile, "/")
		if !ok {
			continue
		}
		now := time.Now()
		s.Triager.AutoStart(ns, name, now, func() (triage.Input, bool) {
			p, ok := s.profileView(ns, name)
			if !ok {
				return triage.Input{}, false
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return s.triageInput(ctx, p, now), true
		})
	}
}

// triageInput gathers what the triage sees about one workload.
func (s *Server) triageInput(ctx context.Context, p profiles.View, now time.Time) triage.Input {
	in := triage.Input{Namespace: p.Namespace, Name: p.Name, Workload: p.Workload, Mode: p.Mode, Canary: p.Canary,
		Capture: p.Capture, LearningSince: p.Since, ApprovedAt: p.Approved, WindowHours: int(triageWindow.Hours()),
		Exec: p.Exec, Connect: p.Connect, Write: p.Write, Drift: p.Drift,
		Images: []string{}, Pods: []string{}, Quarantined: []string{}, Events: []triage.Event{}, Attacks: []triage.Attack{}, CVEs: []triage.CVE{}}
	snap := s.snapshot()
	for _, wv := range snap.Workloads {
		if wv.Workload == p.Workload {
			for _, c := range wv.Containers {
				if !slices.Contains(in.Images, c.Image) {
					in.Images = append(in.Images, c.Image)
				}
			}
		}
	}
	for _, pod := range s.Cluster.Pods() {
		if pod.Status.Phase == "Running" && s.Cluster.WorkloadOf(pod) == p.Workload {
			in.Pods = append(in.Pods, pod.Name)
		}
	}
	sort.Strings(in.Pods)
	if s.Quarantine != nil {
		if qs, err := s.Quarantine.List(ctx); err == nil {
			for _, q := range qs {
				if q.Namespace == p.Namespace && s.Cluster.ParseOwner(q.Namespace, q.Owner, q.Pod) == p.Workload {
					in.Quarantined = append(in.Quarantined, q.Pod)
				}
			}
		}
	}
	for _, c := range reachableCVEs(snap, p) {
		in.CVEs = append(in.CVEs, triage.CVE{ID: c.ID, Severity: c.Severity, Package: c.Package, Status: c.Status})
	}

	type key struct{ action, kind, path, comm string }
	agg := map[key]*triage.Event{}
	since := now.Add(-triageWindow)
	for _, v := range s.Store.Violations() {
		if v.Profile != p.Namespace+"/"+p.Name || v.Time.Before(since) {
			continue
		}
		k := key{v.Action, v.Kind, v.Path, v.Comm}
		e := agg[k]
		if e == nil {
			e = &triage.Event{Action: v.Action, Kind: v.Kind, Path: v.Path, Comm: v.Comm, First: v.Time, Pods: []string{}}
			if s.Knowledge != nil {
				e.Capabilities = s.Knowledge.Tag(v.Action, v.Kind, v.Path)
			}
			agg[k] = e
		}
		e.Count++
		if v.Time.Before(e.First) {
			e.First = v.Time
		}
		if v.Time.After(e.Last) {
			e.Last = v.Time
		}
		if !slices.Contains(e.Pods, v.Pod) && len(e.Pods) < 10 {
			e.Pods = append(e.Pods, v.Pod)
		}
	}
	for _, e := range agg {
		if e.Capabilities == nil {
			e.Capabilities = []string{}
		}
		in.Events = append(in.Events, *e)
	}

	if s.Attacks != nil {
		if rs, err := s.Attacks.List(ctx); err == nil {
			for _, a := range rs {
				if a.Spec.Workload != p.Workload || a.Created.Before(since) {
					continue
				}
				at := triage.Attack{Time: a.Created, Pod: a.Spec.Pod,
					Violation: fmt.Sprintf("%s %s %s by %s", a.Spec.Violation.Action, a.Spec.Violation.Kind, a.Spec.Violation.Path, a.Spec.Violation.Comm)}
				if t := a.Spec.Trigger; t >= 0 && t < len(a.Spec.Requests) {
					at.Trigger = a.Spec.Requests[t].FirstLine()
				}
				in.Attacks = append(in.Attacks, at)
			}
		}
	}
	return in
}

// decideTriageAction applies, completes or dismisses one recommended action.
// Hub actions are checked again against the cluster as it is now.
func (s *Server) decideTriageAction(w http.ResponseWriter, r *http.Request) {
	if s.Triager == nil {
		http.Error(w, "AI triage is not configured", http.StatusServiceUnavailable)
		return
	}
	var body struct {
		Triage   string `json:"triage"`
		ID       int    `json:"id"`
		Decision string `json:"decision"` // apply, done, dismiss
		Note     string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		http.Error(w, "bad body: "+err.Error(), http.StatusBadRequest)
		return
	}
	ns, name := r.PathValue("ns"), r.PathValue("name")
	var conflict error
	apply := func(tr triage.Triage, st triage.Step) error {
		if tr.Namespace != ns || tr.Name != name {
			return errors.New("the triage belongs to another workload")
		}
		p, ok := s.profileView(ns, name)
		if !ok {
			return errors.New("profile not found")
		}
		ctx := r.Context()
		switch st.Hub {
		case "quarantine", "freeze":
			if s.Quarantine == nil {
				return errors.New("quarantine is not available")
			}
			if wl, ok := s.podWorkload(ns, st.Target); !ok || wl != p.Workload {
				conflict = errors.New("pod " + st.Target + " is no longer a running pod of this workload")
				return conflict
			}
			req := quarantine.Request{Freeze: st.Hub == "freeze", Reason: "AI triage " + tr.ID + ": " + st.Reason, By: who(r)}
			if err := s.Quarantine.Quarantine(ctx, ns, st.Target, req, time.Now()); err != nil {
				return err
			}
			metrics.Default.Inc("shield_hub_quarantines_total", "Pods quarantined.", "trigger", "triage")
			if s.Remediation != nil {
				s.Remediation.Action(p.Workload, remediation.EvQuarantined, "pod "+st.Target+" "+st.Hub+" (AI triage, approved)", who(r), time.Now())
			}
			return nil
		case "set-mode":
			return s.Profiles.SetMode(ctx, ns, name, st.Mode, nil, false, time.Now())
		case "exclude":
			kind, value, _ := strings.Cut(st.Target, ":")
			if !slices.Contains(map[string][]string{"exec": p.Exec, "connect": p.Connect, "write": p.Write}[kind], value) {
				conflict = errors.New("the profile no longer has " + st.Target)
				return conflict
			}
			return s.Profiles.Exclude(ctx, ns, name, kind, value)
		case "capture":
			return s.Profiles.SetCapture(ctx, ns, name, true)
		}
		return errors.New("nothing to apply for " + st.Action)
	}
	st, err := s.Triager.Decide(body.Triage, body.ID, body.Decision, body.Note, who(r), time.Now(), apply)
	if err != nil {
		code := http.StatusBadRequest
		if conflict != nil {
			code = http.StatusConflict
		}
		http.Error(w, err.Error(), code)
		return
	}
	if body.Decision == "apply" {
		_ = s.Profiles.Reconcile(r.Context(), time.Now())
		s.mu.Lock()
		s.at = time.Time{}
		s.mu.Unlock()
	}
	what := st.Title
	if st.Target != "" {
		what += " (" + st.Target + ")"
	}
	s.logProfile(r, fmt.Sprintf("AI triage action %s: %s", st.Status, what))
	reply(w, st)
}
