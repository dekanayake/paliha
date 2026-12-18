// Package analyze joins the cluster inventory, scanner findings and agent
// observations into the views the dashboard and the CRD writer use.
package analyze

import (
	"sort"
	"strings"
	"time"

	"shield/hub/internal/cluster"
	"shield/hub/internal/reach"
	"shield/hub/internal/store"
)

// Finding is one CVE in one container of one workload.
type Finding struct {
	Workload         cluster.Workload `json:"workload"`
	Container        string           `json:"container"`
	Image            string           `json:"image"`
	CVE              string           `json:"cve"`
	Severity         string           `json:"severity"`
	Score            float64          `json:"score"`
	Title            string           `json:"title"`
	Package          string           `json:"package"`
	InstalledVersion string           `json:"installedVersion"`
	FixedVersion     string           `json:"fixedVersion"`
	Link             string           `json:"link"`
	Status           reach.Status     `json:"status"`
	Evidence         []string         `json:"evidence"`
	Guarded          bool             `json:"guarded"`          // Phase 2: a block policy covers it
	Traced           bool             `json:"traced,omitempty"` // only known from function tracing, not the scanner
}

// Counts per reachability status.
type Counts struct {
	Executed  int `json:"executed"`
	Loaded    int `json:"loaded"`
	NotLoaded int `json:"notLoaded"`
	Unknown   int `json:"unknown"`
	Total     int `json:"total"`
}

func (c *Counts) add(s reach.Status) {
	c.Total++
	switch s {
	case reach.Executed:
		c.Executed++
	case reach.Loaded:
		c.Loaded++
	case reach.NotLoaded:
		c.NotLoaded++
	default:
		c.Unknown++
	}
}

// ContainerView is one container of a workload.
type ContainerView struct {
	Name         string `json:"name"`
	Image        string `json:"image"`
	Scanned      bool   `json:"scanned"`
	Observations int    `json:"observations"`
}

// WorkloadView is one row of the Workloads screen.
type WorkloadView struct {
	cluster.Workload
	Pods       int             `json:"pods"`
	Nodes      []string        `json:"nodes"`
	Containers []ContainerView `json:"containers"`
	Counts     Counts          `json:"counts"`
	// Reachable critical/high CVEs (executed or loaded).
	ReachableCritical int `json:"reachableCritical"`
	ReachableHigh     int `json:"reachableHigh"`
}

// NodeView is one row of the Nodes screen.
type NodeView struct {
	Name    string       `json:"name"`
	Kernel  string       `json:"kernel"`
	Pods    int          `json:"pods"`
	Agent   *store.Agent `json:"agent,omitempty"`
	AgentOK bool         `json:"agentOK"`
}

// CVEView is one row of the CVE explorer.
type CVEView struct {
	CVE      string       `json:"cve"`
	Severity string       `json:"severity"`
	Score    float64      `json:"score"`
	Title    string       `json:"title"`
	Link     string       `json:"link"`
	Packages []string     `json:"packages"`
	Worst    reach.Status `json:"worst"`
	Findings []Finding    `json:"findings"`
}

// Summary is the Fleet overview.
type Summary struct {
	GeneratedAt         time.Time      `json:"generatedAt"`
	Clusters            int            `json:"clusters"`
	Nodes               int            `json:"nodes"`
	NodesWithAgent      int            `json:"nodesWithAgent"`
	Pods                int            `json:"pods"`
	Workloads           int            `json:"workloads"`
	ScannedWorkloads    int            `json:"scannedWorkloads"`
	Findings            Counts         `json:"findings"`
	UniqueCVEs          int            `json:"uniqueCVEs"`
	ReachableBySeverity map[string]int `json:"reachableBySeverity"`
	Guarded             int            `json:"guarded"`
}

// Snapshot is one full analysis.
type Snapshot struct {
	Summary   Summary
	Workloads []WorkloadView
	Findings  []Finding
	Nodes     []NodeView
}

// AgentStale is how long without a heartbeat before an agent counts as down.
const AgentStale = 2 * time.Minute

type ctrKey struct {
	w         cluster.Workload
	container string
}

// Build computes a snapshot.
// modes maps workloads to their BehaviorProfile mode; a reachable finding in
// a workload in block mode counts as guarded (its consequences are contained
// by the exec allowlist, the CVE itself is still present).
func Build(c *cluster.Cluster, s *store.Store, modes map[cluster.Workload]string, now time.Time) Snapshot {
	// Inventory: workloads and containers from pods.
	type wl struct {
		view  *WorkloadView
		nodes map[string]bool
		ctrs  map[string]*ContainerView
	}
	wls := map[cluster.Workload]*wl{}
	podsPerNode := map[string]int{}
	pods := c.Pods()
	for _, p := range pods {
		podsPerNode[p.Spec.NodeName]++
		w := c.WorkloadOf(p)
		x := wls[w]
		if x == nil {
			x = &wl{view: &WorkloadView{Workload: w}, nodes: map[string]bool{}, ctrs: map[string]*ContainerView{}}
			wls[w] = x
		}
		x.view.Pods++
		if p.Spec.NodeName != "" {
			x.nodes[p.Spec.NodeName] = true
		}
		for _, ct := range p.Spec.Containers {
			if x.ctrs[ct.Name] == nil {
				x.ctrs[ct.Name] = &ContainerView{Name: ct.Name, Image: ct.Image}
			}
		}
	}

	// Observations merged per workload container.
	alive := map[string]bool{}
	podImages := map[string]map[string]string{} // pod UID -> container -> image
	for _, p := range pods {
		alive[string(p.UID)] = true
		m := map[string]string{}
		for _, ct := range p.Spec.Containers {
			m[ct.Name] = ct.Image
		}
		podImages[string(p.UID)] = m
	}
	callImage := map[ctrKey]string{} // image of a pod that made a traced call
	seen := map[ctrKey][]reach.Seen{}
	for _, o := range s.Observations() {
		// Function calls count only from running pods: after a rollout to a
		// fixed image, the old pods' calls must not keep the CVE executed.
		if o.Kind == "func" && !alive[o.PodUID] {
			continue
		}
		k := ctrKey{c.ParseOwner(o.Namespace, o.Owner, o.Pod), o.Container}
		seen[k] = append(seen[k], reach.Seen{Kind: o.Kind, Name: o.Name, Count: o.Count})
		if o.Kind == "func" {
			if img := podImages[o.PodUID][o.Container]; img != "" {
				callImage[k] = img
			}
		}
	}

	// Findings: every scanner result, classified.
	var findings []Finding
	matchedCalls := map[ctrKey]map[string]bool{} // CVEs whose function calls matched a scanner finding
	for _, r := range c.Reports() {
		k := ctrKey{r.Workload, r.Container}
		obs := reach.NewObserved(seen[k])
		calls := reach.FuncCalls(seen[k])
		if x := wls[r.Workload]; x != nil {
			if cv := x.ctrs[r.Container]; cv != nil {
				cv.Scanned = true
			}
		}
		for _, v := range r.Vulns {
			st, ev := reach.Classify(reach.Vuln{Package: v.Resource, PURL: v.PURL, PkgPath: v.PkgPath}, obs)
			// A traced call of the vulnerable function beats any file-level evidence.
			if cs := calls[v.ID]; len(cs) > 0 {
				st, ev = reach.Executed, append(reach.FuncEvidence(cs), ev...)
				if matchedCalls[k] == nil {
					matchedCalls[k] = map[string]bool{}
				}
				matchedCalls[k][v.ID] = true
			}
			findings = append(findings, Finding{
				Workload: r.Workload, Container: r.Container, Image: r.Image,
				CVE: v.ID, Severity: strings.ToUpper(v.Severity), Score: v.Score, Title: v.Title,
				Package: v.Resource, InstalledVersion: v.InstalledVersion, FixedVersion: v.FixedVersion,
				Link: v.PrimaryLink, Status: st, Evidence: ev,
				Guarded: modes[r.Workload] == "block",
			})
		}
	}
	// Function calls of CVEs the scanner did not report for that container,
	// e.g. a library statically linked into another file.
	for k, obs := range seen {
		for cve, cs := range reach.FuncCalls(obs) {
			if matchedCalls[k][cve] {
				continue
			}
			img := callImage[k] // the calling pod's image, not the newest one (rollouts)
			if x := wls[k.w]; x != nil && img == "" {
				if cv := x.ctrs[k.container]; cv != nil {
					img = cv.Image
				}
			}
			findings = append(findings, Finding{
				Workload: k.w, Container: k.container, Image: img,
				CVE: cve, Severity: cs[0].Severity, Package: cs[0].Package,
				Title:  "found by function tracing; not in the scanner report (e.g. statically linked code)",
				Link:   "https://nvd.nist.gov/vuln/detail/" + cve,
				Status: reach.Executed, Evidence: reach.FuncEvidence(cs),
				Guarded: modes[k.w] == "block", Traced: true,
			})
		}
	}
	SortFindings(findings)

	// Roll findings up into workloads and the summary.
	sum := Summary{GeneratedAt: now, Clusters: 1, Pods: len(pods), ReachableBySeverity: map[string]int{}}
	cves := map[string]bool{}
	for i := range findings {
		f := &findings[i]
		cves[f.CVE] = true
		sum.Findings.add(f.Status)
		reachable := f.Status == reach.Executed || f.Status == reach.Loaded
		if reachable {
			sum.ReachableBySeverity[f.Severity]++
		}
		if f.Guarded {
			sum.Guarded++
		}
		if x := wls[f.Workload]; x != nil {
			x.view.Counts.add(f.Status)
			if reachable && f.Severity == "CRITICAL" {
				x.view.ReachableCritical++
			}
			if reachable && f.Severity == "HIGH" {
				x.view.ReachableHigh++
			}
		}
	}
	sum.UniqueCVEs = len(cves)

	views := make([]WorkloadView, 0, len(wls))
	for w, x := range wls {
		for n := range x.nodes {
			x.view.Nodes = append(x.view.Nodes, n)
		}
		sort.Strings(x.view.Nodes)
		for name, cv := range x.ctrs {
			cv.Observations = len(seen[ctrKey{w, name}])
			x.view.Containers = append(x.view.Containers, *cv)
		}
		sort.Slice(x.view.Containers, func(i, j int) bool { return x.view.Containers[i].Name < x.view.Containers[j].Name })
		for _, cv := range x.view.Containers {
			if cv.Scanned {
				sum.ScannedWorkloads++
				break
			}
		}
		views = append(views, *x.view)
	}
	sort.Slice(views, func(i, j int) bool {
		a, b := views[i], views[j]
		if a.ReachableCritical != b.ReachableCritical {
			return a.ReachableCritical > b.ReachableCritical
		}
		if a.Counts.Executed+a.Counts.Loaded != b.Counts.Executed+b.Counts.Loaded {
			return a.Counts.Executed+a.Counts.Loaded > b.Counts.Executed+b.Counts.Loaded
		}
		return a.Workload.String() < b.Workload.String()
	})
	sum.Workloads = len(views)

	// Nodes with agent health.
	agents := s.Agents()
	var nodes []NodeView
	for _, n := range c.Nodes() {
		nv := NodeView{Name: n.Name, Kernel: n.Status.NodeInfo.KernelVersion, Pods: podsPerNode[n.Name]}
		if a, ok := agents[n.Name]; ok {
			a := a
			nv.Agent = &a
			nv.AgentOK = now.Sub(a.LastSeen) < AgentStale
		}
		if nv.AgentOK {
			sum.NodesWithAgent++
		}
		nodes = append(nodes, nv)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Name < nodes[j].Name })
	sum.Nodes = len(nodes)

	return Snapshot{Summary: sum, Workloads: views, Findings: findings, Nodes: nodes}
}

var sevRank = map[string]int{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

func sev(s string) int {
	if r, ok := sevRank[s]; ok {
		return r
	}
	return 4
}

// SortFindings orders by reachability, then severity, then score.
func SortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Status.Rank() != b.Status.Rank() {
			return a.Status.Rank() < b.Status.Rank()
		}
		if sev(a.Severity) != sev(b.Severity) {
			return sev(a.Severity) < sev(b.Severity)
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		return a.CVE < b.CVE
	})
}

// Risk returns reachable, unguarded findings: the work queue.
func (s Snapshot) Risk() []Finding {
	var out []Finding
	for _, f := range s.Findings {
		if (f.Status == reach.Executed || f.Status == reach.Loaded) && !f.Guarded {
			out = append(out, f)
		}
	}
	return out
}

// CVEs groups findings by CVE ID.
func (s Snapshot) CVEs() []CVEView {
	by := map[string]*CVEView{}
	var order []string
	for _, f := range s.Findings {
		v := by[f.CVE]
		if v == nil {
			v = &CVEView{CVE: f.CVE, Severity: f.Severity, Score: f.Score, Title: f.Title, Link: f.Link, Worst: f.Status}
			by[f.CVE] = v
			order = append(order, f.CVE)
		}
		if f.Status.Rank() < v.Worst.Rank() {
			v.Worst = f.Status
		}
		if !contains(v.Packages, f.Package) {
			v.Packages = append(v.Packages, f.Package)
		}
		v.Findings = append(v.Findings, f)
	}
	out := make([]CVEView, 0, len(order))
	for _, id := range order {
		out = append(out, *by[id])
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Worst.Rank() != b.Worst.Rank() {
			return a.Worst.Rank() < b.Worst.Rank()
		}
		if sev(a.Severity) != sev(b.Severity) {
			return sev(a.Severity) < sev(b.Severity)
		}
		return a.Score > b.Score
	})
	return out
}

// WorkloadFindings returns the findings of one workload.
func (s Snapshot) WorkloadFindings(w cluster.Workload) []Finding {
	var out []Finding
	for _, f := range s.Findings {
		if f.Workload == w {
			out = append(out, f)
		}
	}
	return out
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}
