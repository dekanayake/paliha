package profiles

import (
	"context"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"
)

// The warning must judge the time spent learning, not the time since: moving
// from watch to block days later adds nothing to the lists.
func TestLearningWarning(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "shield.local/v1alpha1", "kind": "BehaviorProfile",
		"metadata": map[string]any{"name": "p", "namespace": "n"},
		"spec":     map[string]any{"mode": "learn", "learning": map[string]any{"since": t0.Format(time.RFC3339)}},
	}}
	dyn := fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{GVR: "BehaviorProfileList"}, obj)
	m := &Manager{Dyn: dyn}
	step := func(mode string, at time.Duration, want string) {
		t.Helper()
		ctx, now := context.Background(), t0.Add(at)
		if mode != "" {
			if err := m.SetMode(ctx, "n", "p", mode, nil, false, now); err != nil {
				t.Fatal(err)
			}
		}
		u, err := dyn.Resource(GVR).Namespace("n").Get(ctx, "p", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		got := learningWarning(readSpec(u), now)
		if (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%q at %s: warning %q, want %q", mode, at, got, want)
		}
	}
	day := 24 * time.Hour
	step("", 0, "under 1m")
	step("watch", 5*time.Minute, "learned for 5m,")
	step("block", 20*day, "learned for 5m,")
	step("off", 20*day, "")
	step("learn", 30*day, "under 1m")
	step("", 37*day, "")
	step("block", 38*day, "")
	step("", 90*day, "")

	old := spec{Mode: "block"} // no learning.until
	old.Learning.Since, old.Approval.At = t0.Format(time.RFC3339), t0.Add(time.Hour).Format(time.RFC3339)
	if got := learningWarning(old, t0.Add(90*day)); !strings.Contains(got, "learned for 1h0m,") {
		t.Errorf("older profile: %q", got)
	}

	patched := spec{Mode: "block"} // mode set with kubectl: no until, no approval
	patched.Learning.Since, patched.Learning.Updated = old.Learning.Since, t0.Add(2*time.Hour).Format(time.RFC3339)
	if got := learningWarning(patched, t0.Add(90*day)); !strings.Contains(got, "learned for 2h0m,") {
		t.Errorf("mode set with kubectl: %q", got)
	}
}
