// Package quarantine isolates a compromised pod for investigation.
//
// Quarantine strips the pod's labels (kept in an annotation) and labels it
// shield.local/quarantine=true:
//   - its ReplicaSet or other controller no longer selects it, releases it
//     and starts a replacement, so the service keeps its capacity;
//   - Services no longer select it, so it gets no more traffic;
//   - the agent on its node locks it down in the kernel: every exec,
//     non-loopback connect and write outside /dev, /proc and /sys is refused;
//   - with freeze, the agent also freezes all its processes (cgroup v2).
//
// The pod keeps running (or frozen) with its memory and files intact until
// someone deletes it. Release lifts the lock-down and the freeze; the labels
// stay stripped, so the pod does not rejoin its workload.
package quarantine

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
)

// Label and annotations; the agent reads the first two (agent/internal/policy).
const (
	Label          = "shield.local/quarantine"
	FreezeAnn      = "shield.local/quarantine-freeze"
	OrigLabelsAnn  = "shield.local/original-labels"
	OrigOwnerAnn   = "shield.local/original-owner" // "<Kind>/<name>" of the controller it left
	ReasonAnn      = "shield.local/quarantine-reason"
	ByAnn          = "shield.local/quarantine-by"
	AtAnn          = "shield.local/quarantine-at"
	ReleasedAtAnn  = "shield.local/released-at"
	maxReasonBytes = 512
)

var podsGVR = schema.GroupVersionResource{Version: "v1", Resource: "pods"}

// Manager patches pods.
type Manager struct {
	Dyn dynamic.Interface
}

// Request says how and why.
type Request struct {
	Freeze bool   `json:"freeze"`
	Reason string `json:"reason"`
	By     string `json:"-"`
}

// Pod is one quarantined pod.
type Pod struct {
	Namespace      string            `json:"namespace"`
	Pod            string            `json:"pod"`
	Node           string            `json:"node"`
	Phase          string            `json:"phase"`
	Freeze         bool              `json:"freeze"`
	Reason         string            `json:"reason"`
	By             string            `json:"by"`
	At             string            `json:"at"`
	OriginalLabels map[string]string `json:"originalLabels"`
	Owner          string            `json:"owner"` // controller it left, "<Kind>/<name>"
}

// Quarantine isolates a pod. Calling it again (e.g. to add freeze) keeps
// the original labels recorded the first time.
func (m *Manager) Quarantine(ctx context.Context, ns, name string, req Request, now time.Time) error {
	res := m.Dyn.Resource(podsGVR).Namespace(ns)
	u, err := res.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	if len(req.Reason) > maxReasonBytes {
		req.Reason = req.Reason[:maxReasonBytes]
	}
	labels := map[string]any{Label: "true"}
	orig := map[string]string{}
	for k, v := range u.GetLabels() {
		if k != Label {
			labels[k] = nil // remove
			orig[k] = v
		}
	}
	ann := map[string]any{
		FreezeAnn: fmt.Sprint(req.Freeze), ReasonAnn: req.Reason, ByAnn: req.By,
		AtAnn: now.UTC().Format(time.RFC3339), ReleasedAtAnn: nil,
	}
	if _, done := u.GetAnnotations()[OrigLabelsAnn]; !done || len(orig) > 0 {
		b, _ := json.Marshal(orig)
		ann[OrigLabelsAnn] = string(b)
	}
	for _, o := range u.GetOwnerReferences() {
		if o.Controller != nil && *o.Controller {
			ann[OrigOwnerAnn] = o.Kind + "/" + o.Name
		}
	}
	if u.GetLabels()[Label] == "true" {
		delete(ann, AtAnn) // keep the first time
	}
	return m.patch(ctx, ns, name, labels, ann)
}

// Release lifts the lock-down and thaws the pod.
func (m *Manager) Release(ctx context.Context, ns, name string, now time.Time) error {
	return m.patch(ctx, ns, name, map[string]any{Label: nil},
		map[string]any{FreezeAnn: nil, ReleasedAtAnn: now.UTC().Format(time.RFC3339)})
}

func (m *Manager) patch(ctx context.Context, ns, name string, labels, ann map[string]any) error {
	b, err := json.Marshal(map[string]any{"metadata": map[string]any{"labels": labels, "annotations": ann}})
	if err != nil {
		return err
	}
	_, err = m.Dyn.Resource(podsGVR).Namespace(ns).Patch(ctx, name, types.MergePatchType, b, metav1.PatchOptions{})
	return err
}

// List returns quarantined pods in every namespace, newest first.
func (m *Manager) List(ctx context.Context) ([]Pod, error) {
	l, err := m.Dyn.Resource(podsGVR).List(ctx, metav1.ListOptions{LabelSelector: Label + "=true"})
	if err != nil {
		return nil, err
	}
	out := make([]Pod, 0, len(l.Items))
	for _, u := range l.Items {
		out = append(out, describe(&u))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At > out[j].At })
	return out, nil
}

func describe(u *unstructured.Unstructured) Pod {
	a := u.GetAnnotations()
	node, _, _ := unstructured.NestedString(u.Object, "spec", "nodeName")
	phase, _, _ := unstructured.NestedString(u.Object, "status", "phase")
	p := Pod{Namespace: u.GetNamespace(), Pod: u.GetName(), Node: node, Phase: phase,
		Freeze: a[FreezeAnn] == "true", Reason: a[ReasonAnn], By: a[ByAnn], At: a[AtAnn], Owner: a[OrigOwnerAnn]}
	_ = json.Unmarshal([]byte(a[OrigLabelsAnn]), &p.OriginalLabels)
	return p
}
