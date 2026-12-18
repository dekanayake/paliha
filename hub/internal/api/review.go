package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"time"

	"shield/hub/internal/analyze"
	"shield/hub/internal/profiles"
	"shield/hub/internal/reach"
	"shield/hub/internal/review"
)

func (s *Server) reviewerInfo(w http.ResponseWriter, r *http.Request) {
	if s.Reviewer == nil {
		reply(w, map[string]any{"enabled": false})
		return
	}
	reply(w, map[string]any{"enabled": true, "model": s.Reviewer.LLM.Model, "redactIPs": s.Reviewer.RedactIPs,
		"pending": s.Reviewer.Pending()})
}

func (s *Server) listReviews(w http.ResponseWriter, r *http.Request) {
	if s.Reviewer == nil {
		reply(w, []review.Review{})
		return
	}
	reply(w, limit(s.Reviewer.List(r.URL.Query().Get("namespace"), r.URL.Query().Get("name")), r))
}

func (s *Server) profileView(ns, name string) (profiles.View, bool) {
	for _, v := range s.Profiles.Views() {
		if v.Namespace == ns && v.Name == name {
			return v, true
		}
	}
	return profiles.View{}, false
}

// startReview sends one profile to the LLM reviewer (in the background).
func (s *Server) startReview(w http.ResponseWriter, r *http.Request) {
	if s.Reviewer == nil {
		http.Error(w, "the AI reviewer is not configured (set ANTHROPIC_API_KEY on the hub)", http.StatusServiceUnavailable)
		return
	}
	p, ok := s.profileView(r.PathValue("ns"), r.PathValue("name"))
	if !ok {
		http.Error(w, "profile not found", http.StatusNotFound)
		return
	}
	rv, err := s.Reviewer.Start(s.reviewInput(p), who(r), time.Now())
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	s.logProfile(r, "AI review requested ("+rv.Model+")")
	reply(w, rv) // status "running"; poll GET /api/v1/reviews
}

// reviewInput gathers what the reviewer sees: the profile, the workload's
// images, CVEs seen loaded or executed, and its recent violations.
func (s *Server) reviewInput(p profiles.View) review.Input {
	in := review.Input{Namespace: p.Namespace, Name: p.Name, Workload: p.Workload, Mode: p.Mode,
		LearningSince: p.Since, ApprovedAt: p.Approved, Exec: p.Exec, Connect: p.Connect, Write: p.Write,
		Excluded: p.Excluded, Drift: p.Drift, Decoys: p.Decoys, Images: []string{}, CVEs: []review.CVE{}, Violations: []string{}}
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
	in.CVEs = reachableCVEs(snap, p)

	type key struct{ action, kind, path, comm string }
	counts := map[key]int{}
	since := time.Now().Add(-24 * time.Hour)
	for _, v := range s.Store.Violations() {
		if v.Profile == p.Namespace+"/"+p.Name && v.Time.After(since) {
			counts[key{v.Action, v.Kind, v.Path, v.Comm}]++
		}
	}
	for k, n := range counts {
		in.Violations = append(in.Violations, fmt.Sprintf("%s %s %s by %s ×%d", k.action, k.kind, k.path, k.comm, n))
	}
	sort.Strings(in.Violations)
	return in
}

func reachableCVEs(snap analyze.Snapshot, p profiles.View) []review.CVE {
	out := []review.CVE{}
	seen := map[string]bool{}
	for _, f := range snap.WorkloadFindings(p.Workload) {
		if (f.Status != reach.Executed && f.Status != reach.Loaded) || seen[f.CVE] {
			continue
		}
		seen[f.CVE] = true
		out = append(out, review.CVE{ID: f.CVE, Severity: f.Severity, Package: f.Package, Status: string(f.Status)})
	}
	return out
}

// decideRecommendation applies or dismisses one recommendation. Applying
// re-checks it against the profile as it is now, so a stale review cannot
// change a profile that moved on.
func (s *Server) decideRecommendation(w http.ResponseWriter, r *http.Request) {
	if s.Reviewer == nil {
		http.Error(w, "the AI reviewer is not configured", http.StatusServiceUnavailable)
		return
	}
	var body struct {
		Review   string `json:"review"`
		ID       int    `json:"id"`
		Decision string `json:"decision"` // apply or dismiss
		Note     string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		http.Error(w, "bad body: "+err.Error(), http.StatusBadRequest)
		return
	}
	ns, name := r.PathValue("ns"), r.PathValue("name")
	var conflict error
	apply := func(rv review.Review, rec review.Rec) error {
		if rv.Namespace != ns || rv.Name != name {
			return errors.New("the review belongs to another profile")
		}
		p, ok := s.profileView(ns, name)
		if !ok {
			return errors.New("profile not found")
		}
		ctx := r.Context()
		switch rec.Action {
		case review.ActExclude:
			if !slices.Contains(map[string][]string{"exec": p.Exec, "connect": p.Connect, "write": p.Write}[rec.Kind], rec.Value) {
				conflict = errors.New("the profile no longer has " + rec.Kind + ":" + rec.Value)
				return conflict
			}
			return s.Profiles.Exclude(ctx, ns, name, rec.Kind, rec.Value)
		case review.ActAllow:
			if !slices.Contains(p.Drift, rec.Kind+":"+rec.Value) {
				conflict = errors.New(rec.Kind + ":" + rec.Value + " is no longer drift")
				return conflict
			}
			return s.Profiles.Allow(ctx, ns, name, rec.Kind, rec.Value)
		case review.ActSetMode:
			if rec.Mode != "learn" && rec.Mode != "watch" {
				return errors.New("the reviewer may only set learn or watch")
			}
			return s.Profiles.SetMode(ctx, ns, name, rec.Mode, nil, false, time.Now())
		}
		return errors.New("nothing to apply for a " + rec.Action)
	}
	rec, err := s.Reviewer.Decide(body.Review, body.ID, body.Decision, body.Note, who(r), time.Now(), apply)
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
	what := rec.Action
	switch rec.Action {
	case review.ActExclude, review.ActAllow:
		what += " " + rec.Kind + ":" + rec.Value
	case review.ActSetMode:
		what += " → " + rec.Mode
	}
	s.logProfile(r, fmt.Sprintf("AI recommendation %s: %s", rec.Status, what))
	reply(w, rec)
}
