package policy

import (
	"math"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func pod(ns, name string, l map[string]string) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: l},
		Status: corev1.PodStatus{Phase: corev1.PodRunning}}
}

func TestAssignCanary(t *testing.T) {
	pr := Profile{Namespace: "shop", Name: "web", Mode: "block", Canary: true, PodSelector: map[string]string{"app": "web"}}
	pods := []*corev1.Pod{
		pod("shop", "web-b", map[string]string{"app": "web"}),
		pod("shop", "web-a", map[string]string{"app": "web"}),
		pod("shop", "db-a", map[string]string{"app": "db"}),
		pod("other", "web-c", map[string]string{"app": "web"}),
	}
	got := Assign([]Profile{pr}, pods)
	if len(got) != 2 {
		t.Fatalf("matched %d pods, want 2", len(got))
	}
	if got[0].Pod.Name != "web-a" || got[0].Mode != "block" || got[1].Mode != "watch" {
		t.Fatalf("canary assignment wrong: %s=%s %s=%s", got[0].Pod.Name, got[0].Mode, got[1].Pod.Name, got[1].Mode)
	}
}

func TestAssignSkipsLearn(t *testing.T) {
	pr := Profile{Namespace: "shop", Mode: "learn", PodSelector: map[string]string{"app": "web"}}
	if got := Assign([]Profile{pr}, []*corev1.Pod{pod("shop", "web-a", map[string]string{"app": "web"})}); len(got) != 0 {
		t.Fatalf("learn profile assigned: %v", got)
	}
}

func TestAssignLearnWithDecoys(t *testing.T) {
	pr := Profile{Namespace: "shop", Mode: "learn", PodSelector: map[string]string{"app": "web"}, Decoys: []string{"/root/.aws/credentials"}}
	got := Assign([]Profile{pr}, []*corev1.Pod{pod("shop", "web-a", map[string]string{"app": "web"})})
	if len(got) != 1 || got[0].Mode != "learn" {
		t.Fatalf("learn profile with decoys: %v", got)
	}
}

func TestAssignSkipsQuarantined(t *testing.T) {
	pr := Profile{Namespace: "shop", Mode: "block", PodSelector: map[string]string{"app": "web"}}
	q := pod("shop", "web-a", map[string]string{"app": "web", QuarantineLabel: "true"})
	q.Annotations = map[string]string{FreezeAnnotation: "true"}
	if got := Assign([]Profile{pr}, []*corev1.Pod{q}); len(got) != 0 {
		t.Fatalf("quarantined pod assigned: %v", got)
	}
	if isQ, fr := Quarantined(q); !isQ || !fr {
		t.Fatalf("Quarantined = %v, %v", isQ, fr)
	}
}

func TestIDNeverZero(t *testing.T) {
	if ID("shop", "web") == 0 {
		t.Fatal("zero ID")
	}
}

// Seen on a node pulling the image for the first time: the pod started at :51,
// the image was unpacked at :58, the container started at :59. The image's
// programs must not count as new; a file dropped later must.
func TestStartSecSlowImagePull(t *testing.T) {
	const cid = "1111111111111111111111111111111111111111111111111111111111111111"
	podStart := time.Date(2026, 12, 22, 18, 56, 51, 0, time.UTC)
	unpacked, started, dropped := podStart.Add(7*time.Second), podStart.Add(8*time.Second), podStart.Add(time.Minute)

	p := pod("shop", "invoices", nil)
	p.Status.StartTime = &metav1.Time{Time: podStart}
	p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", ContainerID: "containerd://" + cid,
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.Time{Time: started}}}}}

	got := StartSec(p, cid)
	if unpacked.Unix() > got {
		t.Error("a program from the image counts as new")
	}
	if dropped.Unix() <= got {
		t.Error("a program dropped after the start does not count as new")
	}

	if StartSec(p, "") != math.MaxInt64 {
		t.Error("the pod cgroup must not use a start time")
	}
	p.Status.ContainerStatuses[0].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{}}
	if StartSec(p, cid) != math.MaxInt64 {
		t.Error("a container not reported running yet must not use a start time")
	}
}
