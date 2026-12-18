package quarantine

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
)

func pod(labels map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": "web-1", "namespace": "shop", "labels": labels},
		"spec":     map[string]any{"nodeName": "n1"},
	}}
}

func TestQuarantineAndRelease(t *testing.T) {
	ctx := context.Background()
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{podsGVR: "PodList"},
		pod(map[string]any{"app": "web", "pod-template-hash": "abc"}))
	m := &Manager{Dyn: dyn}
	t0 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	if err := m.Quarantine(ctx, "shop", "web-1", Request{Reason: "decoy opened", By: "auto"}, t0); err != nil {
		t.Fatal(err)
	}
	// Again, with freeze: original labels and the first time are kept.
	if err := m.Quarantine(ctx, "shop", "web-1", Request{Freeze: true, By: "admin@example.com"}, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	u, _ := dyn.Resource(podsGVR).Namespace("shop").Get(ctx, "web-1", metav1.GetOptions{})
	if got := u.GetLabels(); len(got) != 1 || got[Label] != "true" {
		t.Fatalf("labels = %v, want only the quarantine label", got)
	}
	ps, err := m.List(ctx)
	if err != nil || len(ps) != 1 {
		t.Fatalf("List = %v, %v", ps, err)
	}
	p := ps[0]
	if !p.Freeze || p.At != "2026-12-07T10:00:00Z" || p.OriginalLabels["app"] != "web" || p.OriginalLabels["pod-template-hash"] != "abc" || p.Node != "n1" {
		t.Fatalf("pod = %+v", p)
	}
	if err := m.Release(ctx, "shop", "web-1", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	u, _ = dyn.Resource(podsGVR).Namespace("shop").Get(ctx, "web-1", metav1.GetOptions{})
	if _, ok := u.GetLabels()[Label]; ok {
		t.Fatal("still labelled after release")
	}
	if _, ok := u.GetAnnotations()[FreezeAnn]; ok {
		t.Fatal("still frozen after release")
	}
	if ps, _ := m.List(ctx); len(ps) != 0 {
		t.Fatalf("List after release = %v", ps)
	}
}
