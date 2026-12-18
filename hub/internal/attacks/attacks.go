// Package attacks stores attack records (a violation plus the pod's recent
// events and inbound requests, captured by the agent and already redacted)
// as AttackRecord objects, and turns them into draft test cases.
package attacks

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"shield/hub/internal/cluster"
	"shield/hub/internal/store"
)

// GVR of the AttackRecord CRD.
var GVR = schema.GroupVersionResource{Group: "shield.local", Version: "v1alpha1", Resource: "attackrecords"}

// Event and Request mirror the agent's recorder types.
type Event struct {
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"`
	Detail string    `json:"detail"`
	PID    uint32    `json:"pid,omitempty"`
}

type Request struct {
	Time      time.Time `json:"time"`
	PID       uint32    `json:"pid"`
	HTTP      bool      `json:"http"`
	Text      string    `json:"text,omitempty"`
	Raw       []byte    `json:"raw,omitempty"` // base64 in JSON
	Truncated bool      `json:"truncated,omitempty"`
}

// Bytes is the request as sent on the wire.
func (r Request) Bytes() []byte {
	if r.Text != "" {
		return []byte(r.Text)
	}
	return r.Raw
}

// FirstLine is e.g. "POST /upload HTTP/1.1".
func (r Request) FirstLine() string {
	line, _, _ := strings.Cut(string(r.Bytes()), "\n")
	line = strings.TrimSpace(line)
	if len(line) > 120 {
		line = line[:120] + "…"
	}
	return line
}

type recorded struct {
	Events   []Event   `json:"events"`
	Requests []Request `json:"requests"`
}

// Spec is the AttackRecord spec.
type Spec struct {
	Workload  cluster.Workload `json:"workload"`
	Pod       string           `json:"pod"`
	Container string           `json:"container"`
	Node      string           `json:"node"`
	Image     string           `json:"image,omitempty"`
	Ports     []int32          `json:"ports,omitempty"`
	Violation store.Violation  `json:"violation"`
	Events    []Event          `json:"events"`
	Requests  []Request        `json:"requests"`
	// Trigger is the index in Requests of the request most likely to have
	// caused the violation: the last HTTP request read before it.
	Trigger int `json:"trigger"`
}

// Record is an AttackRecord as the API returns it.
type Record struct {
	Namespace string    `json:"namespace"`
	Name      string    `json:"name"`
	Created   time.Time `json:"created"`
	Spec      Spec      `json:"spec"`
}

// Store reads and writes AttackRecord objects.
type Store struct {
	Dyn     dynamic.Interface
	Cluster *cluster.Cluster
}

// Save creates an AttackRecord from a violation that carries a record.
func (s *Store) Save(ctx context.Context, v store.Violation, raw json.RawMessage) (string, error) {
	var rec recorded
	if err := json.Unmarshal(raw, &rec); err != nil {
		return "", fmt.Errorf("decode record: %w", err)
	}
	v.Record = nil
	spec := Spec{
		Workload: s.Cluster.ParseOwner(v.Namespace, v.Owner, v.Pod), Pod: v.Pod, Container: v.Container,
		Node: v.Node, Violation: v, Events: rec.Events, Requests: rec.Requests, Trigger: trigger(rec.Requests, v.Time),
	}
	if p := s.pod(v.Namespace, v.Pod); p != nil {
		for _, c := range p.Spec.Containers {
			if c.Name == v.Container {
				spec.Image = c.Image
				for _, port := range c.Ports {
					spec.Ports = append(spec.Ports, port.ContainerPort)
				}
			}
		}
	}
	body, err := toMap(spec)
	if err != nil {
		return "", err
	}
	pod := v.Pod
	if len(pod) > 40 {
		pod = pod[:40]
	}
	name := dnsName(pod) + "-" + dnsName(v.Kind) + "-" + v.Time.UTC().Format("20060102-150405")
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "shield.local/v1alpha1", "kind": "AttackRecord",
		"metadata": map[string]any{
			"name": name, "namespace": v.Namespace,
			"labels": map[string]any{
				"shield.local/workload": dnsName(spec.Workload.Name), "shield.local/kind": dnsName(v.Kind),
			},
		},
		"spec": body,
	}}
	_, err = s.Dyn.Resource(GVR).Namespace(v.Namespace).Create(ctx, obj, metav1.CreateOptions{})
	return name, err
}

func (s *Store) pod(ns, name string) *corev1.Pod {
	for _, p := range s.Cluster.Pods() {
		if p.Namespace == ns && p.Name == name {
			return p
		}
	}
	return nil
}

// trigger picks the last HTTP request read before the violation, else the
// last request, else -1.
func trigger(reqs []Request, at time.Time) int {
	best := -1
	for i, r := range reqs {
		if !r.Time.After(at.Add(time.Second)) && r.HTTP {
			best = i
		}
	}
	if best < 0 && len(reqs) > 0 {
		best = len(reqs) - 1
	}
	return best
}

// List returns all records, newest first.
func (s *Store) List(ctx context.Context) ([]Record, error) {
	l, err := s.Dyn.Resource(GVR).Namespace("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]Record, 0, len(l.Items))
	for i := range l.Items {
		if r, err := fromObj(&l.Items[i]); err == nil {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out, nil
}

// Get returns one record.
func (s *Store) Get(ctx context.Context, ns, name string) (Record, error) {
	u, err := s.Dyn.Resource(GVR).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return Record{}, err
	}
	return fromObj(u)
}

// Prune deletes records older than cutoff.
func (s *Store) Prune(ctx context.Context, cutoff time.Time) (int, error) {
	rs, err := s.List(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range rs {
		if r.Created.Before(cutoff) {
			if s.Dyn.Resource(GVR).Namespace(r.Namespace).Delete(ctx, r.Name, metav1.DeleteOptions{}) == nil {
				n++
			}
		}
	}
	return n, nil
}

func fromObj(u *unstructured.Unstructured) (Record, error) {
	r := Record{Namespace: u.GetNamespace(), Name: u.GetName(), Created: u.GetCreationTimestamp().Time}
	b, err := json.Marshal(u.Object["spec"])
	if err != nil {
		return r, err
	}
	return r, json.Unmarshal(b, &r.Spec)
}

func toMap(v any) (map[string]any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, json.Unmarshal(b, &m)
}

// dnsName lowercases and replaces characters a Kubernetes name or label
// value cannot have.
func dnsName(s string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(s) {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.':
			b.WriteRune(c)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-.")
	if len(out) > 63 {
		out = strings.Trim(out[:63], "-.")
	}
	return out
}
