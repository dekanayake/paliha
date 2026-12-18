package remediation

import (
	"testing"
	"time"

	"shield/hub/internal/analyze"
	"shield/hub/internal/cluster"
	"shield/hub/internal/reach"
	"shield/hub/internal/store"
)

var orders = cluster.Workload{Namespace: "acme-shop", Kind: "Deployment", Name: "orders"}

func snap(image string, guarded bool, findings ...analyze.Finding) analyze.Snapshot {
	for i := range findings {
		findings[i].Guarded = guarded
	}
	return analyze.Snapshot{
		Workloads: []analyze.WorkloadView{{Workload: orders, Pods: 1, Containers: []analyze.ContainerView{{Name: "app", Image: image}}}},
		Findings:  findings,
	}
}

func pyyaml(image string, st reach.Status) analyze.Finding {
	return analyze.Finding{Workload: orders, Container: "app", Image: image, CVE: "CVE-2017-18342", Severity: "CRITICAL",
		Package: "pyyaml", InstalledVersion: "3.13", Status: st, Evidence: []string{"module yaml imported"}}
}

func types(v View) []string {
	var out []string
	for _, e := range v.Workloads[0].Events {
		out = append(out, e.Type)
	}
	return out
}

func TestLifecycle(t *testing.T) {
	tr := New()
	t0 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	scannedV2 := false
	scanned := func(w cluster.Workload, c, img string) bool { return img == "acme/orders:2" && scannedV2 }

	// not reachable: not tracked
	tr.Update(snap("acme/orders:1", false, pyyaml("acme/orders:1", reach.NotLoaded)), scanned, nil, t0)
	if len(tr.View("").Workloads) != 0 {
		t.Fatal("not-loaded finding tracked")
	}
	tr.Update(snap("acme/orders:1", false, pyyaml("acme/orders:1", reach.Loaded)), scanned, nil, t0.Add(time.Minute))
	tr.Update(snap("acme/orders:1", true, pyyaml("acme/orders:1", reach.Loaded)), scanned, nil, t0.Add(2*time.Minute))
	tr.Violations([]store.Violation{
		{Time: t0.Add(3 * time.Minute), Namespace: "acme-shop", Pod: "orders-1", Action: "denied", Kind: "exec", Path: "/usr/bin/id", Comm: "python"},
		{Time: t0.Add(3 * time.Minute), Namespace: "acme-shop", Pod: "orders-1", Action: "denied", Kind: "exec", Path: "/usr/bin/id", Comm: "python"},
	}, func(ns, owner, pod string) cluster.Workload { return orders })
	tr.Action(orders, EvQuarantined, "pod orders-1 quarantined", "admin@example.com", t0.Add(4*time.Minute))

	// rollout: the finding disappears, but the new image is not scanned yet
	tr.Update(snap("acme/orders:2", true), scanned, nil, t0.Add(5*time.Minute))
	if s := tr.View("").Workloads[0].Issues[0].State; s != Guarded {
		t.Fatalf("state before scan = %s, want guarded", s)
	}
	scannedV2 = true
	tr.Update(snap("acme/orders:2", true), scanned, nil, t0.Add(6*time.Minute))

	v := tr.View("")
	is := v.Workloads[0].Issues[0]
	if is.State != Fixed || is.FixedImage != "acme/orders:2" || is.Attacks != 2 || is.Quarantines != 1 || is.GuardedAt == nil {
		t.Fatalf("issue = %+v", is)
	}
	want := []string{EvDetected, EvGuarded, EvAttack, EvQuarantined, EvRollout, EvFixed}
	got := types(v)
	if len(got) != len(want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("events = %v, want %v", got, want)
		}
	}
	if v.Workloads[0].Events[2].Count != 2 {
		t.Fatalf("repeated attack not folded: %+v", v.Workloads[0].Events[2])
	}

	// persisted and restored
	b, changed, err := tr.Marshal()
	if err != nil || !changed {
		t.Fatal(changed, err)
	}
	tr2 := New()
	if err := tr2.Restore(b); err != nil || tr2.View("").Summary[Fixed] != 1 {
		t.Fatalf("restore: %v %v", err, tr2.View("").Summary)
	}

	// reappears: reopened
	tr.Update(snap("acme/orders:2", false, pyyaml("acme/orders:2", reach.Executed)), scanned, nil, t0.Add(7*time.Minute))
	if s := tr.View("").Workloads[0].Issues[0].State; s != Reachable {
		t.Fatalf("state after reappearing = %s", s)
	}
}

func TestNormImage(t *testing.T) {
	for _, c := range [][2]string{
		{"docker.io/library/python:3.9", "python:3.9"},
		{"nginx", "library/nginx:latest"},
		{"shield-local/acme-orders:1", "shield-local/acme-orders:1"},
		{"registry:5000/a/b", "registry:5000/a/b:latest"},
	} {
		if NormImage(c[0]) != NormImage(c[1]) {
			t.Errorf("%s != %s (%s, %s)", c[0], c[1], NormImage(c[0]), NormImage(c[1]))
		}
	}
}

func TestMinSeverity(t *testing.T) {
	tr := New()
	tr.MinSeverity = "HIGH"
	low := pyyaml("acme/orders:1", reach.Loaded)
	low.CVE, low.Severity = "CVE-2020-0001", "LOW"
	traced := pyyaml("acme/orders:1", reach.Executed)
	traced.CVE, traced.Severity, traced.Traced = "CVE-2022-37434", "UNKNOWN", true
	tr.Update(snap("acme/orders:1", false, pyyaml("acme/orders:1", reach.Loaded), low, traced), nil, nil, time.Now())
	if n := len(tr.View("").Workloads[0].Issues); n != 2 {
		t.Fatalf("tracked %d issues, want 2 (critical + traced)", n)
	}
}
