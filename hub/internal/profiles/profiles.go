// Package profiles creates and maintains one BehaviorProfile per workload.
//
// New profiles start in learn mode: the hub keeps their program allowlist
// equal to what the workload's pods executed since learning started. An
// admin reviews the list and switches the mode to watch, then block; from
// then on the list is frozen and anything else shows up as drift.
package profiles

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"shield/hub/internal/cluster"
	"shield/hub/internal/store"
)

// GVR of the BehaviorProfile CRD.
var GVR = schema.GroupVersionResource{Group: "shield.local", Version: "v1alpha1", Resource: "behaviorprofiles"}

// Modes an admin may set.
var Modes = []string{"off", "learn", "watch", "block"}

// skipNamespaces are platform namespaces that never get a profile.
var skipNamespaces = map[string]bool{
	"kube-system": true, "kube-public": true, "kube-node-lease": true, "local-path-storage": true,
	"trivy-system": true, "shield-system": true, "shield-verify": true,
}

// Labels the controllers add per revision; selecting on them would break
// on the next rollout.
var revisionLabels = []string{"pod-template-hash", "controller-revision-hash", "pod-template-generation", "statefulset.kubernetes.io/pod-name"}

// View is a profile as the dashboard shows it.
type View struct {
	Namespace string           `json:"namespace"`
	Name      string           `json:"name"`
	Workload  cluster.Workload `json:"workload"`
	Mode      string           `json:"mode"`
	Canary    bool             `json:"canary"`
	Capture   bool             `json:"capture"`
	Decoys    []string         `json:"decoys"`
	// AutoQuarantine: quarantine a pod as soon as it opens a decoy.
	AutoQuarantine bool     `json:"autoQuarantine"`
	Exec           []string `json:"exec"`
	ExecFile       []string `json:"execFile"` // "name -> file": the only files a name may start
	Connect        []string `json:"connect"`
	Write          []string `json:"write"`
	Excluded       []string `json:"excluded"` // "<kind>:<value>", never learned
	Since          string   `json:"learningSince"`
	Updated        string   `json:"learningUpdated"`
	Approved       string   `json:"approvedAt,omitempty"`
	// LearningWarning says why the learned lists may be incomplete; empty
	// when the workload learned long enough.
	LearningWarning string `json:"learningWarning,omitempty"`
	// Drift: what the workload did that the profile does not allow, as
	// "<kind>:<value>". In watch/block it is what would be (or was) refused.
	Drift []string `json:"drift"`
}

// Manager reconciles profiles and serves mode changes.
type Manager struct {
	Dyn     dynamic.Interface
	Cluster *cluster.Cluster
	Store   *store.Store
	// MinLearning is how long a profile must learn before it may watch or
	// block (the plan says 7 days in production; 0 for demos).
	MinLearning time.Duration

	mu    sync.RWMutex
	views []View
}

// Views returns the profiles from the last reconcile.
func (m *Manager) Views() []View {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.Clone(m.views)
}

// ModesByWorkload returns the mode per workload, for the analysis.
func (m *Manager) ModesByWorkload() map[cluster.Workload]string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := map[cluster.Workload]string{}
	for _, v := range m.views {
		out[v.Workload] = v.Mode
	}
	return out
}

type spec struct {
	Workload struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"workload"`
	Mode     string   `json:"mode"`
	Canary   bool     `json:"canary"`
	Capture  bool     `json:"capture"`
	Decoys   []string `json:"decoys"`
	AutoQ    bool     `json:"autoQuarantine"`
	Exec     []string `json:"exec"`
	ExecFile []string `json:"execFile"`
	Connect  []string `json:"connect"`
	Write    []string `json:"write"`
	Excluded []string `json:"excluded"`
	Learning struct {
		Since   string `json:"since"`
		Updated string `json:"updated"`
		Until   string `json:"until"` // when it left learn; empty while learning
	} `json:"learning"`
	Approval struct {
		At string `json:"at"`
	} `json:"approval"`
}

func readSpec(u *unstructured.Unstructured) spec {
	var body struct {
		Spec spec `json:"spec"`
	}
	raw, _ := json.Marshal(u.Object)
	_ = json.Unmarshal(raw, &body)
	return body.Spec
}

// startupWindow: observations this soon after a running pod started are
// its startup behaviour, learned whatever the learning window.
const startupWindow = 2 * time.Minute

// recommendedLearning covers weekly jobs; a shorter time gives a warning,
// never a refusal (that is MinLearning).
const recommendedLearning = 7 * 24 * time.Hour

// learningWarning explains why a profile's lists may miss normal behaviour,
// or returns "" when it learned for long enough (or its start is unknown).
func learningWarning(s spec, now time.Time) string {
	from, err := time.Parse(time.RFC3339, s.Learning.Since)
	if err != nil || s.Mode == "off" {
		return ""
	}
	end, until := now, s.Learning.Until
	if until == "" && s.Mode != "learn" {
		// From before learning.until existed, or the mode was changed with
		// kubectl: then the last change to the lists is all that is known.
		if until = s.Approval.At; until == "" {
			until = s.Learning.Updated
		}
	}
	if until != "" {
		if end, err = time.Parse(time.RFC3339, until); err != nil {
			return ""
		}
	}
	learned := end.Sub(from).Round(time.Minute)
	if learned >= recommendedLearning {
		return ""
	}
	text := strings.TrimSuffix(learned.String(), "0s")
	if learned < time.Minute {
		text = "under 1m"
	}
	return fmt.Sprintf("learned for %s, 7 days recommended: block may refuse normal behaviour not seen yet", text)
}

// Reconcile creates missing profiles, refreshes learning ones, and
// recomputes drift.
func (m *Manager) Reconcile(ctx context.Context, now time.Time) error {
	ts := now.UTC().Format(time.RFC3339)
	res := m.Dyn.Resource(GVR)

	list, err := res.List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	existing := map[cluster.Workload]*unstructured.Unstructured{}
	for i := range list.Items {
		u := &list.Items[i]
		s := readSpec(u)
		existing[cluster.Workload{Namespace: u.GetNamespace(), Kind: s.Workload.Kind, Name: s.Workload.Name}] = u
	}

	// Workloads and their pod selectors, from running pods.
	selectors := map[cluster.Workload]map[string]string{}
	for _, p := range m.Cluster.Pods() {
		if skipNamespaces[p.Namespace] || p.Status.Phase != corev1.PodRunning {
			continue
		}
		w := m.Cluster.WorkloadOf(p)
		if w.Kind == "Pod" || selectors[w] != nil {
			continue
		}
		sel := map[string]string{}
		for k, v := range p.Labels {
			if !slices.Contains(revisionLabels, k) {
				sel[k] = v
			}
		}
		if len(sel) > 0 {
			selectors[w] = sel
		}
	}

	// What each workload did (exec, connect, write), with when last seen.
	// Startup behaviour of running pods (entrypoint, runtime hooks) always
	// counts: it happens once, usually before the profile exists, and a
	// container restarted in block mode must be able to do it again.
	podStart := map[string]time.Time{}
	for _, p := range m.Cluster.Pods() {
		if p.Status.StartTime != nil {
			podStart[string(p.UID)] = p.Status.StartTime.Time
		}
	}
	type item struct {
		w    cluster.Workload
		kind string
	}
	type when struct {
		last    time.Time
		startup bool
	}
	seen := map[item]map[string]when{}
	for _, o := range m.Store.Observations() {
		if !slices.Contains(kinds, o.Kind) {
			continue
		}
		k := item{m.Cluster.ParseOwner(o.Namespace, o.Owner, o.Pod), o.Kind}
		if seen[k] == nil {
			seen[k] = map[string]when{}
		}
		cur := seen[k][o.Name]
		if o.LastSeen.After(cur.last) {
			cur.last = o.LastSeen
		}
		if start, alive := podStart[o.PodUID]; alive && !o.FirstSeen.After(start.Add(startupWindow)) {
			cur.startup = true
		}
		seen[k][o.Name] = cur
	}
	since := func(w cluster.Workload, kind, t string, excluded []string) []string {
		from, _ := time.Parse(time.RFC3339, t)
		var out []string
		for v, s := range seen[item{w, kind}] {
			if (s.startup || !s.last.Before(from)) && !slices.Contains(excluded, kind+":"+v) {
				out = append(out, v)
			}
		}
		sort.Strings(out)
		return out
	}

	var errs []string
	for w, sel := range selectors {
		if existing[w] != nil {
			continue
		}
		obj := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": GVR.Group + "/" + GVR.Version,
			"kind":       "BehaviorProfile",
			"metadata": map[string]any{
				"name": objName(w), "namespace": w.Namespace,
				"labels": map[string]any{"app.kubernetes.io/managed-by": "shield-hub"},
			},
			"spec": map[string]any{
				"workload":    map[string]any{"kind": w.Kind, "name": w.Name},
				"mode":        "learn",
				"podSelector": map[string]any{"matchLabels": toAny(sel)},
				"exec":        []any{},
				"execFile":    []any{},
				"connect":     []any{},
				"write":       []any{},
				"learning":    map[string]any{"since": ts, "updated": ts, "programs": int64(0)},
			},
		}}
		u, err := res.Namespace(w.Namespace).Create(ctx, obj, metav1.CreateOptions{})
		if err != nil {
			errs = append(errs, fmt.Sprintf("create %s: %v", w, err))
			continue
		}
		existing[w] = u
	}

	var views []View
	for w, u := range existing {
		s := readSpec(u)
		if s.Mode == "learn" {
			ex := since(w, "exec", s.Learning.Since, s.Excluded)
			ef := since(w, "execFile", s.Learning.Since, s.Excluded)
			co := since(w, "connect", s.Learning.Since, s.Excluded)
			wr := since(w, "write", s.Learning.Since, s.Excluded)
			if !slices.Equal(ex, s.Exec) || !slices.Equal(ef, s.ExecFile) || !slices.Equal(co, s.Connect) || !slices.Equal(wr, s.Write) {
				_ = unstructured.SetNestedStringSlice(u.Object, ex, "spec", "exec")
				_ = unstructured.SetNestedStringSlice(u.Object, ef, "spec", "execFile")
				_ = unstructured.SetNestedStringSlice(u.Object, co, "spec", "connect")
				_ = unstructured.SetNestedStringSlice(u.Object, wr, "spec", "write")
				_ = unstructured.SetNestedField(u.Object, ts, "spec", "learning", "updated")
				_ = unstructured.SetNestedField(u.Object, int64(len(ex)), "spec", "learning", "programs")
				if _, err := res.Namespace(w.Namespace).Update(ctx, u, metav1.UpdateOptions{}); err != nil {
					errs = append(errs, fmt.Sprintf("update %s: %v", w, err))
				} else {
					s.Exec, s.ExecFile, s.Connect, s.Write, s.Learning.Updated = ex, ef, co, wr, ts
				}
			}
		}
		from := s.Learning.Since
		if s.Approval.At != "" {
			from = s.Approval.At
		}
		var drift []string
		for kind, allowed := range map[string][]string{"exec": s.Exec, "execFile": s.ExecFile, "connect": s.Connect, "write": s.Write} {
			for _, v := range since(w, kind, from, nil) {
				if kind == "execFile" && !boundName(s.ExecFile, v) {
					continue // the name alone decides, and shows up as exec
				}
				if !slices.Contains(allowed, v) {
					drift = append(drift, kind+":"+v)
				}
			}
		}
		sort.Strings(drift)
		views = append(views, View{
			Namespace: u.GetNamespace(), Name: u.GetName(), Workload: w, Mode: s.Mode, Canary: s.Canary, Capture: s.Capture,
			Decoys: nonNil(s.Decoys), AutoQuarantine: s.AutoQ,
			Exec: nonNil(s.Exec), ExecFile: nonNil(s.ExecFile), Connect: nonNil(s.Connect), Write: nonNil(s.Write), Excluded: nonNil(s.Excluded),
			Since: s.Learning.Since, Updated: s.Learning.Updated, Approved: s.Approval.At,
			LearningWarning: learningWarning(s, now), Drift: nonNil(drift),
		})
	}
	sort.Slice(views, func(i, j int) bool { return views[i].Workload.String() < views[j].Workload.String() })
	m.mu.Lock()
	m.views = views
	m.mu.Unlock()
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// SetCapture turns the attack recorder's request capture on or off.
func (m *Manager) SetCapture(ctx context.Context, ns, name string, on bool) error {
	res := m.Dyn.Resource(GVR).Namespace(ns)
	u, err := res.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	if err := unstructured.SetNestedField(u.Object, on, "spec", "capture"); err != nil {
		return err
	}
	_, err = res.Update(ctx, u, metav1.UpdateOptions{})
	return err
}

// maxDecoys bounds spec.decoys; each one makes the kernel check every file
// open of the workload's pods.
const maxDecoys = 32

// SetDecoys sets a profile's decoy files (absolute paths of files, as the
// container sees them) and whether opening one quarantines the pod.
func (m *Manager) SetDecoys(ctx context.Context, ns, name string, decoys []string, auto bool) error {
	if len(decoys) > maxDecoys {
		return fmt.Errorf("at most %d decoys", maxDecoys)
	}
	vals := make([]any, 0, len(decoys))
	for _, d := range decoys {
		if !strings.HasPrefix(d, "/") || strings.HasSuffix(d, "/") || len(d) > 255 || strings.Contains(d, "/../") {
			return fmt.Errorf("decoy %q: need an absolute file path, at most 255 bytes", d)
		}
		vals = append(vals, d)
	}
	res := m.Dyn.Resource(GVR).Namespace(ns)
	u, err := res.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	_ = unstructured.SetNestedSlice(u.Object, vals, "spec", "decoys")
	_ = unstructured.SetNestedField(u.Object, auto, "spec", "autoQuarantine")
	_, err = res.Update(ctx, u, metav1.UpdateOptions{})
	return err
}

// AutoQuarantine reports whether profile "ns/name" quarantines on a decoy.
func (m *Manager) AutoQuarantine(profile string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, v := range m.views {
		if v.Namespace+"/"+v.Name == profile {
			return v.AutoQuarantine
		}
	}
	return false
}

// SetMode changes one profile's mode (and canary flag). Leaving learn
// freezes the program list; returning to learn restarts learning from now.
func (m *Manager) SetMode(ctx context.Context, ns, name, mode string, canary *bool, force bool, now time.Time) error {
	if !slices.Contains(Modes, mode) {
		return fmt.Errorf("mode must be one of %v", Modes)
	}
	res := m.Dyn.Resource(GVR).Namespace(ns)
	u, err := res.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	if s := readSpec(u); (mode == "watch" || mode == "block") && s.Mode == "learn" && !force {
		started, _ := time.Parse(time.RFC3339, s.Learning.Since)
		if left := m.MinLearning - now.Sub(started); left > 0 {
			return fmt.Errorf("profile has learned for %s; the minimum is %s (retry with force to override)",
				now.Sub(started).Round(time.Second), m.MinLearning)
		}
	}
	ts := now.UTC().Format(time.RFC3339)
	if mode == "learn" {
		unstructured.RemoveNestedField(u.Object, "spec", "learning", "until")
	} else if readSpec(u).Mode == "learn" {
		_ = unstructured.SetNestedField(u.Object, ts, "spec", "learning", "until")
	}
	_ = unstructured.SetNestedField(u.Object, mode, "spec", "mode")
	if canary != nil {
		_ = unstructured.SetNestedField(u.Object, *canary, "spec", "canary")
	}
	if mode == "learn" {
		_ = unstructured.SetNestedField(u.Object, ts, "spec", "learning", "since")
		unstructured.RemoveNestedField(u.Object, "spec", "approval")
	} else {
		_ = unstructured.SetNestedField(u.Object, mode, "spec", "approval", "mode")
		_ = unstructured.SetNestedField(u.Object, ts, "spec", "approval", "at")
	}
	_, err = res.Update(ctx, u, metav1.UpdateOptions{})
	return err
}

// KillSwitch moves every blocking profile to watch. It returns how many.
func (m *Manager) KillSwitch(ctx context.Context, now time.Time) (int, error) {
	n := 0
	for _, v := range m.Views() {
		if v.Mode == "block" {
			if err := m.SetMode(ctx, v.Namespace, v.Name, "watch", nil, true, now); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

// Exclude removes an entry from a profile and keeps it from being learned
// again: for something seen during learning that should never be allowed,
// such as an attack. kind is one of kinds.
func (m *Manager) Exclude(ctx context.Context, ns, name, kind, value string) error {
	if !slices.Contains(kinds, kind) {
		return fmt.Errorf("kind must be one of %v", kinds)
	}
	res := m.Dyn.Resource(GVR).Namespace(ns)
	u, err := res.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	list, _, _ := unstructured.NestedStringSlice(u.Object, "spec", kind)
	list = slices.DeleteFunc(list, func(s string) bool { return s == value })
	_ = unstructured.SetNestedStringSlice(u.Object, list, "spec", kind)
	ex, _, _ := unstructured.NestedStringSlice(u.Object, "spec", "excluded")
	if e := kind + ":" + value; !slices.Contains(ex, e) {
		ex = append(ex, e)
	}
	_ = unstructured.SetNestedStringSlice(u.Object, ex, "spec", "excluded")
	_, err = res.Update(ctx, u, metav1.UpdateOptions{})
	return err
}

// Allow adds an entry to a profile that is no longer learning, e.g. normal
// behaviour that shows up as drift, and takes it off the excluded list.
// kind is one of kinds.
func (m *Manager) Allow(ctx context.Context, ns, name, kind, value string) error {
	if !slices.Contains(kinds, kind) {
		return fmt.Errorf("kind must be one of %v", kinds)
	}
	if value == "" {
		return fmt.Errorf("value is required")
	}
	res := m.Dyn.Resource(GVR).Namespace(ns)
	u, err := res.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	if mode, _, _ := unstructured.NestedString(u.Object, "spec", "mode"); mode == "learn" {
		return fmt.Errorf("the profile is learning; it adds what it sees by itself")
	}
	list, _, _ := unstructured.NestedStringSlice(u.Object, "spec", kind)
	if !slices.Contains(list, value) {
		list = append(list, value)
		sort.Strings(list)
	}
	_ = unstructured.SetNestedStringSlice(u.Object, list, "spec", kind)
	ex, _, _ := unstructured.NestedStringSlice(u.Object, "spec", "excluded")
	ex = slices.DeleteFunc(ex, func(s string) bool { return s == kind+":"+value })
	_ = unstructured.SetNestedStringSlice(u.Object, ex, "spec", "excluded")
	_, err = res.Update(ctx, u, metav1.UpdateOptions{})
	return err
}

// kinds are the rule kinds; each is also the name of its list in the spec.
var kinds = []string{"exec", "execFile", "connect", "write"}

// boundName reports whether the program name in pair ("name -> file") has
// files in the list. Names without any (learned by an older agent, or added
// by hand) may start whatever file they lead to.
func boundName(list []string, pair string) bool {
	name, _, _ := strings.Cut(pair, " -> ")
	return slices.ContainsFunc(list, func(s string) bool { return strings.HasPrefix(s, name+" -> ") })
}

func objName(w cluster.Workload) string { return strings.ToLower(w.Kind + "-" + w.Name) }

func toAny(m map[string]string) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
