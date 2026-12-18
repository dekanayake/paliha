// Package crd writes one ReachabilityReport per workload, so reachability is
// visible with kubectl and to GitOps/policy tools, not only on the dashboard.
package crd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"shield/hub/internal/analyze"
	"shield/hub/internal/cluster"
)

// GVR of the ReachabilityReport CRD.
var GVR = schema.GroupVersionResource{Group: "shield.local", Version: "v1alpha1", Resource: "reachabilityreports"}

const fieldManager = "shield-hub"

// maxCVEs caps entries per report to stay well under the 1.5 MiB object limit.
const maxCVEs = 300

// Writer applies reports and skips unchanged ones.
type Writer struct {
	dyn  dynamic.Interface
	last map[string]string // object key -> content hash
}

func NewWriter(dyn dynamic.Interface) *Writer {
	return &Writer{dyn: dyn, last: map[string]string{}}
}

type entry struct {
	CVE       string   `json:"cve"`
	Container string   `json:"container"`
	Severity  string   `json:"severity"`
	Package   string   `json:"package"`
	Version   string   `json:"installedVersion"`
	Fixed     string   `json:"fixedVersion,omitempty"`
	Status    string   `json:"status"`
	Evidence  []string `json:"evidence"`
}

// Write applies one report per scanned workload. It returns the number written.
func (w *Writer) Write(ctx context.Context, snap analyze.Snapshot) (int, error) {
	written := 0
	for _, wv := range snap.Workloads {
		if wv.Counts.Total == 0 {
			continue // not scanned yet
		}
		fs := snap.WorkloadFindings(wv.Workload) // already sorted, most urgent first
		entries := make([]entry, 0, min(len(fs), maxCVEs))
		for i, f := range fs {
			if i == maxCVEs {
				break
			}
			entries = append(entries, entry{f.CVE, f.Container, f.Severity, f.Package, f.InstalledVersion, f.FixedVersion, string(f.Status), f.Evidence})
		}
		obj := build(wv, entries, len(fs) > maxCVEs)
		key := wv.Workload.String()
		h := hash(obj.Object["report"])
		if w.last[key] == h {
			continue
		}
		_, err := w.dyn.Resource(GVR).Namespace(wv.Namespace).Apply(ctx, obj.GetName(), obj,
			metav1.ApplyOptions{FieldManager: fieldManager, Force: true})
		if err != nil {
			return written, err
		}
		w.last[key] = h
		written++
	}
	return written, nil
}

func build(wv analyze.WorkloadView, entries []entry, truncated bool) *unstructured.Unstructured {
	var raw []any
	b, _ := json.Marshal(entries)
	_ = json.Unmarshal(b, &raw)
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": GVR.Group + "/" + GVR.Version,
		"kind":       "ReachabilityReport",
		"metadata": map[string]any{
			"name":      name(wv.Workload),
			"namespace": wv.Namespace,
			"labels": map[string]any{
				"app.kubernetes.io/managed-by": "shield-hub",
				"shield.local/workload-kind":   wv.Kind,
				"shield.local/workload-name":   wv.Name,
			},
		},
		"report": map[string]any{
			"workload": map[string]any{"kind": wv.Kind, "name": wv.Name},
			"summary": map[string]any{
				"executed":  int64(wv.Counts.Executed),
				"loaded":    int64(wv.Counts.Loaded),
				"notLoaded": int64(wv.Counts.NotLoaded),
				"unknown":   int64(wv.Counts.Unknown),
				"total":     int64(wv.Counts.Total),
			},
			"truncated": truncated,
			"cves":      raw,
		},
	}}
}

func name(w cluster.Workload) string {
	n := strings.ToLower(w.Kind + "-" + w.Name)
	if len(n) > 253 {
		n = n[:253]
	}
	return n
}

func hash(v any) string {
	b, _ := json.Marshal(v)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
