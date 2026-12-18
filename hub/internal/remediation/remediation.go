// Package remediation follows each reachable vulnerability from detection
// to fix, and logs what happened to its workload in between: attacks the
// kernel refused, decoys opened, quarantines, profile changes, rollouts.
//
// Issue lifecycle (one per workload, container and CVE):
//
//	reachable  the vulnerable code was executed or loaded in a running pod
//	guarded    same, and the workload's profile blocks (attacks are refused)
//	fixed      the CVE is gone after the image changed: the scanner's report
//	           for the new image does not list it (or, for a CVE known only
//	           from function tracing, the function is no longer called)
//	gone       the workload was deleted
//
// A fixed issue that shows up again is reopened.
package remediation

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"shield/hub/internal/analyze"
	"shield/hub/internal/cluster"
	"shield/hub/internal/reach"
	"shield/hub/internal/store"
)

// Issue states.
const (
	Reachable = "reachable"
	Guarded   = "guarded"
	Fixed     = "fixed"
	Gone      = "gone"
)

// Issue is one vulnerability in one workload container.
type Issue struct {
	Workload    cluster.Workload `json:"workload"`
	Container   string           `json:"container"`
	CVE         string           `json:"cve"`
	Severity    string           `json:"severity"`
	Package     string           `json:"package"`
	Installed   string           `json:"installedVersion"`
	FixedIn     string           `json:"fixedVersion"`
	Title       string           `json:"title"`
	Link        string           `json:"link"`
	Traced      bool             `json:"traced,omitempty"`
	State       string           `json:"state"`
	Reach       string           `json:"reach"` // executed | loaded (last seen)
	Evidence    string           `json:"evidence"`
	Image       string           `json:"image"`                // where it was found
	FixedImage  string           `json:"fixedImage,omitempty"` // where it is gone
	DetectedAt  time.Time        `json:"detectedAt"`
	GuardedAt   *time.Time       `json:"guardedAt,omitempty"`
	FixedAt     *time.Time       `json:"fixedAt,omitempty"`
	Attacks     int              `json:"attacks"` // refused / reported actions in the workload while open
	LastAttack  *time.Time       `json:"lastAttack,omitempty"`
	Quarantines int              `json:"quarantines"`
}

// Event is one line of a workload's timeline.
type Event struct {
	Time     time.Time        `json:"time"`
	Last     time.Time        `json:"last"` // repeats of the same event are counted
	Workload cluster.Workload `json:"workload"`
	Type     string           `json:"type"`
	Detail   string           `json:"detail"`
	CVE      string           `json:"cve,omitempty"`
	By       string           `json:"by,omitempty"`
	Count    int              `json:"count"`
}

// Event types.
const (
	EvDetected    = "detected"
	EvGuarded     = "guarded"
	EvUnguarded   = "unguarded"
	EvAttack      = "attack-refused"
	EvWouldDeny   = "attack-logged"
	EvDecoy       = "decoy-opened"
	EvQuarantined = "quarantined"
	EvReleased    = "released"
	EvProfile     = "profile-changed"
	EvRollout     = "image-changed"
	EvFixed       = "fixed"
	EvReopened    = "reopened"
	EvGone        = "workload-removed"
	EvCrash       = "container-restarted"
)

const (
	maxEvents   = 5000
	repeatAfter = 10 * time.Minute // same event within this window: Count++
)

// Tracker holds issues and events. Safe for concurrent use.
type Tracker struct {
	// MinSeverity: reachable findings below it are not tracked (function-
	// traced ones always are). "" tracks everything.
	MinSeverity string

	mu     sync.Mutex
	issues map[string]*Issue
	events []Event
	images map[string]string // "<workload>|<container>" -> image
	starts map[string]int32  // "<workload>|<container>|<pod>" -> restart count
	dirty  bool
}

// New returns an empty tracker.
func New() *Tracker {
	return &Tracker{issues: map[string]*Issue{}, images: map[string]string{}, starts: map[string]int32{}}
}

func key(w cluster.Workload, container, cve string) string {
	return w.String() + "|" + container + "|" + cve
}

// Scanned says whether the scanner has a report for this image in this
// workload container.
type Scanned func(w cluster.Workload, container, image string) bool

// Update compares the current analysis with the tracked issues.
func (t *Tracker) Update(snap analyze.Snapshot, scanned Scanned, pods []PodState, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()

	current := map[string]string{} // workload container -> image now
	live := map[cluster.Workload]bool{}
	for _, w := range snap.Workloads {
		if w.Pods == 0 {
			continue
		}
		live[w.Workload] = true
		for _, c := range w.Containers {
			k := w.Workload.String() + "|" + c.Name
			current[k] = c.Image
			if old, ok := t.images[k]; ok && old != c.Image {
				t.add(Event{Time: now, Workload: w.Workload, Type: EvRollout, Detail: fmt.Sprintf("container %s: %s → %s", c.Name, old, c.Image)})
			}
			t.images[k] = c.Image
		}
	}
	for k := range t.images {
		if _, ok := current[k]; !ok {
			delete(t.images, k)
		}
	}
	t.restarts(pods, now)

	present := map[string]bool{}
	for _, f := range snap.Findings {
		k := key(f.Workload, f.Container, f.CVE)
		present[k] = true
		if f.Status != reach.Executed && f.Status != reach.Loaded {
			continue
		}
		if !f.Traced && !t.severe(f.Severity) {
			continue
		}
		ev := ""
		if len(f.Evidence) > 0 {
			ev = f.Evidence[0]
		}
		is := t.issues[k]
		switch {
		case is == nil:
			is = &Issue{Workload: f.Workload, Container: f.Container, CVE: f.CVE, DetectedAt: now, State: Reachable}
			t.issues[k] = is
			t.add(Event{Time: now, Workload: f.Workload, CVE: f.CVE, Type: EvDetected,
				Detail: fmt.Sprintf("%s %s in %s %s is %s: %s", f.Severity, f.CVE, f.Package, f.InstalledVersion, f.Status, ev)})
		case is.State == Fixed || is.State == Gone:
			is.State, is.FixedAt, is.FixedImage, is.GuardedAt = Reachable, nil, "", nil
			t.add(Event{Time: now, Workload: f.Workload, CVE: f.CVE, Type: EvReopened,
				Detail: fmt.Sprintf("%s is %s again in %s", f.CVE, f.Status, f.Image)})
		}
		is.Severity, is.Package, is.Installed, is.FixedIn = f.Severity, f.Package, f.InstalledVersion, f.FixedVersion
		is.Title, is.Link, is.Traced, is.Reach, is.Evidence = f.Title, f.Link, f.Traced, string(f.Status), ev
		if f.Image != "" {
			is.Image = f.Image
		}
		if f.Guarded && is.State != Guarded {
			is.State = Guarded
			ts := now
			is.GuardedAt = &ts
			t.add(Event{Time: now, Workload: f.Workload, CVE: f.CVE, Type: EvGuarded,
				Detail: fmt.Sprintf("%s guarded: the workload's profile blocks, the kernel refuses anything outside it", f.CVE)})
		} else if !f.Guarded && is.State == Guarded {
			is.State, is.GuardedAt = Reachable, nil
			t.add(Event{Time: now, Workload: f.Workload, CVE: f.CVE, Type: EvUnguarded,
				Detail: fmt.Sprintf("%s no longer guarded: the profile left block mode", f.CVE)})
		}
		t.dirty = true
	}

	for k, is := range t.issues {
		if !is.Traced && !t.severe(is.Severity) && (is.State == Reachable || is.State == Guarded) {
			delete(t.issues, k) // below a raised threshold
			continue
		}
		if is.State == Fixed || is.State == Gone || present[k] {
			continue
		}
		if !live[is.Workload] {
			is.State = Gone
			t.add(Event{Time: now, Workload: is.Workload, CVE: is.CVE, Type: EvGone, Detail: "workload deleted; " + is.CVE + " closed"})
			continue
		}
		img := current[is.Workload.String()+"|"+is.Container]
		if img == "" || sameImage(img, is.Image) {
			continue // same image: the finding only dropped out (e.g. scan in progress)
		}
		if !is.Traced && !scanned(is.Workload, is.Container, img) {
			continue // new image not scanned yet
		}
		is.State, is.FixedImage = Fixed, img
		ts := now
		is.FixedAt = &ts
		how := "the scanner's report for the new image does not list it"
		if is.Traced {
			how = "the vulnerable function is no longer called"
		}
		t.add(Event{Time: now, Workload: is.Workload, CVE: is.CVE, Type: EvFixed,
			Detail: fmt.Sprintf("%s fixed: %s → %s; %s", is.CVE, is.Image, img, how)})
	}
}

// PodState is what Update needs from a pod to see crashes.
type PodState struct {
	Workload cluster.Workload
	Pod      string
	Statuses map[string]ContainerState // by container name
}

// ContainerState is a container's restart count and last exit.
type ContainerState struct {
	Restarts int32
	Reason   string // last termination reason, e.g. Error, OOMKilled
	ExitCode int32
}

func (t *Tracker) restarts(pods []PodState, now time.Time) {
	seen := map[string]bool{}
	for _, p := range pods {
		for name, st := range p.Statuses {
			k := p.Workload.String() + "|" + name + "|" + p.Pod
			seen[k] = true
			if prev, ok := t.starts[k]; ok && st.Restarts > prev {
				t.add(Event{Time: now, Workload: p.Workload, Type: EvCrash,
					Detail: fmt.Sprintf("container %s of pod %s restarted (last exit %d, %s)", name, p.Pod, st.ExitCode, st.Reason)})
			}
			t.starts[k] = st.Restarts
		}
	}
	for k := range t.starts {
		if !seen[k] {
			delete(t.starts, k)
		}
	}
}

// Violations adds attacks to the timelines and counts them on open issues.
func (t *Tracker) Violations(vs []store.Violation, workloadOf func(ns, owner, pod string) cluster.Workload) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, v := range vs {
		w := workloadOf(v.Namespace, v.Owner, v.Pod)
		typ := EvWouldDeny
		switch v.Action {
		case "denied":
			typ = EvAttack
		case "decoy-opened":
			typ = EvDecoy
		}
		detail := fmt.Sprintf("%s %s %s by %s in pod %s [%s]", v.Action, v.Kind, v.Path, v.Comm, v.Pod, v.Mode)
		if v.AttackRecord != "" {
			detail += "; recorded as AttackRecord " + v.AttackRecord
		}
		t.add(Event{Time: v.Time, Workload: w, Type: typ, Detail: detail})
		for _, is := range t.issues {
			if is.Workload == w && (is.State == Reachable || is.State == Guarded) {
				is.Attacks++
				ts := v.Time
				is.LastAttack = &ts
			}
		}
	}
}

// Action logs something a person (or the hub) did to a workload.
func (t *Tracker) Action(w cluster.Workload, typ, detail, by string, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if typ == EvQuarantined {
		for _, is := range t.issues {
			if is.Workload == w && (is.State == Reachable || is.State == Guarded) {
				is.Quarantines++
			}
		}
	}
	t.add(Event{Time: now, Workload: w, Type: typ, Detail: detail, By: by})
}

// add appends an event, folding a repeat of a recent identical one.
func (t *Tracker) add(e Event) {
	t.dirty = true
	if e.Last.IsZero() {
		e.Last = e.Time
	}
	if e.Count == 0 {
		e.Count = 1
	}
	for i := len(t.events) - 1; i >= 0 && i >= len(t.events)-50; i-- {
		p := &t.events[i]
		if p.Workload == e.Workload && p.Type == e.Type && p.Detail == e.Detail && p.By == e.By && e.Time.Sub(p.Last) < repeatAfter {
			p.Count++
			if e.Time.After(p.Last) {
				p.Last = e.Time
			}
			return
		}
	}
	t.events = append(t.events, e)
	if len(t.events) > maxEvents {
		t.events = t.events[len(t.events)-maxEvents:]
	}
}

// WorkloadView is one workload's issues and timeline, for the dashboard.
type WorkloadView struct {
	Workload cluster.Workload `json:"workload"`
	State    string           `json:"state"` // worst issue state: reachable > guarded > fixed > gone
	Issues   []Issue          `json:"issues"`
	Events   []Event          `json:"events"` // oldest first
	Counts   map[string]int   `json:"counts"` // issues per state
}

// View is the Remediation tab.
type View struct {
	Summary   map[string]int `json:"summary"` // issues per state
	Workloads []WorkloadView `json:"workloads"`
}

var stateRank = map[string]int{Reachable: 0, Guarded: 1, Fixed: 2, Gone: 3}

// View returns issues grouped by workload; workloads with an unguarded
// reachable issue first. namespace filters when not empty.
func (t *Tracker) View(namespace string) View {
	t.mu.Lock()
	defer t.mu.Unlock()
	byW := map[cluster.Workload]*WorkloadView{}
	get := func(w cluster.Workload) *WorkloadView {
		v := byW[w]
		if v == nil {
			v = &WorkloadView{Workload: w, State: Gone, Counts: map[string]int{}}
			byW[w] = v
		}
		return v
	}
	sum := map[string]int{}
	for _, is := range t.issues {
		if namespace != "" && is.Workload.Namespace != namespace {
			continue
		}
		v := get(is.Workload)
		v.Issues = append(v.Issues, *is)
		v.Counts[is.State]++
		sum[is.State]++
		if stateRank[is.State] < stateRank[v.State] {
			v.State = is.State
		}
	}
	for _, e := range t.events {
		if v := byW[e.Workload]; v != nil {
			v.Events = append(v.Events, e)
		}
	}
	out := View{Summary: sum, Workloads: []WorkloadView{}}
	for _, v := range byW {
		sort.Slice(v.Issues, func(i, j int) bool {
			a, b := v.Issues[i], v.Issues[j]
			if stateRank[a.State] != stateRank[b.State] {
				return stateRank[a.State] < stateRank[b.State]
			}
			if sevRank(a.Severity) != sevRank(b.Severity) {
				return sevRank(a.Severity) < sevRank(b.Severity)
			}
			return a.CVE < b.CVE
		})
		out.Workloads = append(out.Workloads, *v)
	}
	sort.Slice(out.Workloads, func(i, j int) bool {
		a, b := out.Workloads[i], out.Workloads[j]
		if stateRank[a.State] != stateRank[b.State] {
			return stateRank[a.State] < stateRank[b.State]
		}
		return a.Workload.String() < b.Workload.String()
	})
	return out
}

func (t *Tracker) severe(sev string) bool {
	return t.MinSeverity == "" || sevRank(sev) <= sevRank(t.MinSeverity)
}

func sevRank(s string) int {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return 0
	case "HIGH":
		return 1
	case "MEDIUM":
		return 2
	case "LOW":
		return 3
	}
	return 4
}

type state struct {
	Issues map[string]*Issue `json:"issues"`
	Events []Event           `json:"events"`
	Images map[string]string `json:"images"`
}

// Marshal returns the state to persist, and whether it changed since the
// last call.
func (t *Tracker) Marshal() ([]byte, bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.dirty {
		return nil, false, nil
	}
	b, err := json.Marshal(state{Issues: t.issues, Events: t.events, Images: t.images})
	if err == nil {
		t.dirty = false
	}
	return b, err == nil, err
}

// Restore loads persisted state.
func (t *Tracker) Restore(b []byte) error {
	var s state
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if s.Issues != nil {
		t.issues = s.Issues
	}
	t.events = s.Events
	if s.Images != nil {
		t.images = s.Images
	}
	return nil
}

// sameImage compares image references as Kubernetes and the scanner write
// them (docker.io/library/ prefixes, implicit :latest).
func sameImage(a, b string) bool { return NormImage(a) == NormImage(b) }

// NormImage normalizes an image reference for comparison.
func NormImage(s string) string {
	s = strings.TrimPrefix(s, "docker.io/")
	s = strings.TrimPrefix(s, "index.docker.io/")
	s = strings.TrimPrefix(s, "library/")
	if i := strings.Index(s, "@"); i >= 0 {
		s = s[:i]
	}
	if j := strings.LastIndex(s, "/"); !strings.Contains(s[j+1:], ":") {
		s += ":latest"
	}
	return s
}
