// Package events turns shield violations into Kubernetes Events on the pod,
// so app teams see them in `kubectl describe pod` and `kubectl get events`.
package events

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"shield/hub/internal/store"
)

// Recorder writes one Event per distinct (pod, action, kind, target) and
// bumps its count on repeats, like the kubelet's event aggregation.
type Recorder struct {
	CS kubernetes.Interface

	mu   sync.Mutex
	seen map[string]*corev1.Event
}

// Record emits events for a batch of violations.
func (r *Recorder) Record(ctx context.Context, vs []store.Violation) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen == nil {
		r.seen = map[string]*corev1.Event{}
	}
	for _, v := range vs {
		if v.Namespace == "" || v.Pod == "" {
			continue
		}
		key := strings.Join([]string{v.Namespace, v.Pod, v.Action, v.Kind, v.Path}, "|")
		now := metav1.NewTime(time.Now())
		if ev := r.seen[key]; ev != nil {
			ev.Count++
			ev.LastTimestamp = now
			if upd, err := r.CS.CoreV1().Events(v.Namespace).Update(ctx, ev, metav1.UpdateOptions{}); err == nil {
				r.seen[key] = upd
				continue
			}
			delete(r.seen, key) // gone (TTL): create a new one
		}
		reason, typ := "ShieldWouldDeny", corev1.EventTypeNormal
		msg := fmt.Sprintf("%s %s %s by %s (pid %d), outside BehaviorProfile %s [%s mode]", v.Action, v.Kind, v.Path, v.Comm, v.PID, v.Profile, v.Mode)
		switch {
		case v.Action == "decoy-opened":
			reason, typ = "ShieldDecoyOpened", corev1.EventTypeWarning
			msg = fmt.Sprintf("decoy file %s opened by %s (pid %d); nothing legitimate reads it", v.Path, v.Comm, v.PID)
		case v.Action == "denied":
			reason, typ = "ShieldDenied", corev1.EventTypeWarning
		}
		ev := &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{GenerateName: v.Pod + ".shield.", Namespace: v.Namespace},
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: v.Namespace, Name: v.Pod, APIVersion: "v1", FieldPath: fmt.Sprintf("spec.containers{%s}", v.Container)},
			Reason:         reason,
			Type:           typ,
			Message:        msg,
			Source:         corev1.EventSource{Component: "runtime-shield", Host: v.Node},
			FirstTimestamp: now, LastTimestamp: now, Count: 1,
		}
		if made, err := r.CS.CoreV1().Events(v.Namespace).Create(ctx, ev, metav1.CreateOptions{}); err == nil {
			r.seen[key] = made
		}
	}
}
