// Package policy turns BehaviorProfile objects into the desired kernel state
// for the pods on this node.
package policy

import (
	"encoding/json"
	"hash/fnv"
	"math"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// GVR of the BehaviorProfile CRD.
var GVR = schema.GroupVersionResource{Group: "shield.local", Version: "v1alpha1", Resource: "behaviorprofiles"}

// Profile is the part of a BehaviorProfile the agent enforces.
type Profile struct {
	Namespace   string
	Name        string
	ID          uint32
	Mode        string // off | learn | watch | block
	Canary      bool   // block only the first pod; watch the rest
	PodSelector map[string]string
	Exec        []string
	ExecFile    []string // "name -> file": the only files a name may start
	Connect     []string // "ip:port"
	Write       []string // directories, ending in "/"
	Capture     bool     // attack recorder: capture inbound requests
	Decoys      []string // decoy files (full paths): any open is reported
}

// ID derives a stable profile ID for the kernel maps.
func ID(namespace, name string) uint32 {
	h := fnv.New32a()
	h.Write([]byte(namespace + "/" + name))
	if id := h.Sum32(); id != 0 {
		return id
	}
	return 1 // 0 is the quarantine profile in the kernel maps
}

// Parse reads a BehaviorProfile object.
func Parse(u *unstructured.Unstructured) (Profile, bool) {
	var body struct {
		Spec struct {
			Mode        string `json:"mode"`
			Canary      bool   `json:"canary"`
			PodSelector struct {
				MatchLabels map[string]string `json:"matchLabels"`
			} `json:"podSelector"`
			Exec     []string `json:"exec"`
			ExecFile []string `json:"execFile"`
			Connect  []string `json:"connect"`
			Write    []string `json:"write"`
			Capture  bool     `json:"capture"`
			Decoys   []string `json:"decoys"`
		} `json:"spec"`
	}
	raw, err := json.Marshal(u.Object)
	if err != nil || json.Unmarshal(raw, &body) != nil {
		return Profile{}, false
	}
	if len(body.Spec.PodSelector.MatchLabels) == 0 {
		return Profile{}, false // never match every pod in a namespace by accident
	}
	return Profile{
		Namespace: u.GetNamespace(), Name: u.GetName(), ID: ID(u.GetNamespace(), u.GetName()),
		Mode: body.Spec.Mode, Canary: body.Spec.Canary,
		PodSelector: body.Spec.PodSelector.MatchLabels, Exec: body.Spec.Exec, ExecFile: body.Spec.ExecFile,
		Connect: body.Spec.Connect, Write: body.Spec.Write, Capture: body.Spec.Capture,
		Decoys: body.Spec.Decoys,
	}, true
}

// Assignment is the effective mode of one pod under one profile.
type Assignment struct {
	Pod     *corev1.Pod
	Profile Profile
	Mode    string
}

// Quarantine label and annotation, set by the hub on a pod.
const (
	QuarantineLabel  = "shield.local/quarantine"        // "true": lock the pod down
	FreezeAnnotation = "shield.local/quarantine-freeze" // "true": also freeze its processes
)

// Quarantined reports whether a pod is quarantined, and whether frozen.
func Quarantined(p *corev1.Pod) (quarantined, freeze bool) {
	if p.Labels[QuarantineLabel] != "true" {
		return false, false
	}
	return true, p.Annotations[FreezeAnnotation] == "true"
}

// StartSec returns the time after which a changed program file counts as new
// in a container: when that container started. The pod's own start is too
// early: the kubelet sets it before it pulls the image, and unpacking gives
// every image file a fresh change time.
//
// Until the pod status shows the container running (or for the pod's own
// cgroup, containerID ""), nothing counts as new. The exec allowlist applies
// all along, and the agent re-applies policy on every pod status change.
func StartSec(p *corev1.Pod, containerID string) int64 {
	if containerID == "" {
		return math.MaxInt64
	}
	for _, list := range [][]corev1.ContainerStatus{p.Status.InitContainerStatuses, p.Status.ContainerStatuses, p.Status.EphemeralContainerStatuses} {
		for _, cs := range list {
			if strings.HasSuffix(cs.ContainerID, containerID) && cs.State.Running != nil && !cs.State.Running.StartedAt.IsZero() {
				return cs.State.Running.StartedAt.Unix()
			}
		}
	}
	return math.MaxInt64
}

// Assign matches profiles to running pods. With Canary set and mode block,
// only the first pod (by name) blocks; the others watch. Learning profiles
// with decoys are assigned too, so decoy opens are reported while learning.
// Quarantined pods are left out: the caller locks them down instead.
func Assign(profiles []Profile, pods []*corev1.Pod) []Assignment {
	var out []Assignment
	for _, pr := range profiles {
		if pr.Mode != "watch" && pr.Mode != "block" && !(pr.Mode == "learn" && len(pr.Decoys) > 0) {
			continue
		}
		sel := labels.SelectorFromSet(pr.PodSelector)
		var matched []*corev1.Pod
		for _, p := range pods {
			if q, _ := Quarantined(p); q {
				continue
			}
			if p.Namespace == pr.Namespace && p.Status.Phase == corev1.PodRunning && sel.Matches(labels.Set(p.Labels)) {
				matched = append(matched, p)
			}
		}
		sort.Slice(matched, func(i, j int) bool { return matched[i].Name < matched[j].Name })
		for i, p := range matched {
			mode := pr.Mode
			if pr.Canary && mode == "block" && i > 0 {
				mode = "watch"
			}
			out = append(out, Assignment{Pod: p, Profile: pr, Mode: mode})
		}
	}
	return out
}
