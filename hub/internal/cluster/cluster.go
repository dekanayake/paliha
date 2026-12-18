// Package cluster watches the Kubernetes objects the hub joins together:
// pods, ReplicaSets (to name Deployments), nodes, and Trivy Operator's
// VulnerabilityReports.
package cluster

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	appslisters "k8s.io/client-go/listers/apps/v1"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
)

// VulnReportGVR is Trivy Operator's per-container scan result.
var VulnReportGVR = schema.GroupVersionResource{Group: "aquasecurity.github.io", Version: "v1alpha1", Resource: "vulnerabilityreports"}

// Workload identifies what owns pods: Deployment, StatefulSet, DaemonSet,
// Job, CronJob, or the bare Pod.
type Workload struct {
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
}

func (w Workload) String() string { return w.Namespace + "/" + w.Kind + "/" + w.Name }

// Vulnerability is one finding in a Trivy report.
type Vulnerability struct {
	ID               string  `json:"vulnerabilityID"`
	Resource         string  `json:"resource"`
	InstalledVersion string  `json:"installedVersion"`
	FixedVersion     string  `json:"fixedVersion"`
	Severity         string  `json:"severity"`
	Score            float64 `json:"score"`
	Title            string  `json:"title"`
	PrimaryLink      string  `json:"primaryLink"`
	PURL             string  `json:"packagePURL"`
	PkgPath          string  `json:"pkgPath"`
}

// VulnReport is a Trivy report reduced to what the hub uses.
type VulnReport struct {
	Workload  Workload
	Container string
	Image     string
	Updated   string // report.updateTimestamp, RFC 3339
	Vulns     []Vulnerability
}

// Cluster holds the informers.
type Cluster struct {
	pods    corelisters.PodLister
	nodes   corelisters.NodeLister
	rs      appslisters.ReplicaSetLister
	reports cache.GenericLister
}

// Start begins watching and waits for the first full sync.
func Start(ctx context.Context, cs kubernetes.Interface, dyn dynamic.Interface) (*Cluster, error) {
	f := informers.NewSharedInformerFactory(cs, 0)
	c := &Cluster{
		pods:  f.Core().V1().Pods().Lister(),
		nodes: f.Core().V1().Nodes().Lister(),
		rs:    f.Apps().V1().ReplicaSets().Lister(),
	}
	f.Start(ctx.Done())
	for t, ok := range f.WaitForCacheSync(ctx.Done()) {
		if !ok {
			return nil, fmt.Errorf("sync %v", t)
		}
	}
	// Scanner findings are optional: without Trivy Operator the hub still
	// serves inventory, observations and enforcement, with no CVE findings.
	if _, err := cs.Discovery().ServerResourcesForGroupVersion(VulnReportGVR.GroupVersion().String()); err != nil {
		slog.Warn("no VulnerabilityReports (Trivy Operator not installed?); CVE findings disabled", "err", err)
		return c, nil
	}
	df := dynamicinformer.NewDynamicSharedInformerFactory(dyn, 0)
	c.reports = df.ForResource(VulnReportGVR).Lister()
	df.Start(ctx.Done())
	for r, ok := range df.WaitForCacheSync(ctx.Done()) {
		if !ok {
			return nil, fmt.Errorf("sync %v", r)
		}
	}
	return c, nil
}

// Pods lists every pod.
func (c *Cluster) Pods() []*corev1.Pod {
	ps, _ := c.pods.List(labels.Everything())
	return ps
}

// Nodes lists every node.
func (c *Cluster) Nodes() []*corev1.Node {
	ns, _ := c.nodes.List(labels.Everything())
	return ns
}

// WorkloadOf names the workload that owns a pod.
func (c *Cluster) WorkloadOf(p *corev1.Pod) Workload {
	ref := metav1.GetControllerOf(p)
	if ref == nil {
		// A quarantined pod left its controller; it still belongs to it.
		if kind, name, ok := strings.Cut(p.Annotations["shield.local/original-owner"], "/"); ok {
			return c.Normalize(p.Namespace, kind, name)
		}
		return Workload{p.Namespace, "Pod", p.Name}
	}
	return c.Normalize(p.Namespace, ref.Kind, ref.Name)
}

// Normalize climbs ReplicaSet → Deployment, so pods, agent
// reports and Trivy reports all name the same workload.
func (c *Cluster) Normalize(ns, kind, name string) Workload {
	switch kind {
	case "ReplicaSet":
		if rs, err := c.rs.ReplicaSets(ns).Get(name); err == nil {
			if ref := metav1.GetControllerOf(rs); ref != nil && ref.Kind == "Deployment" {
				return Workload{ns, "Deployment", ref.Name}
			}
		} else if i := strings.LastIndex(name, "-"); i > 0 {
			// ReplicaSet already gone: strip the pod-template hash.
			return Workload{ns, "Deployment", name[:i]}
		}
	}
	return Workload{ns, kind, name}
}

// ParseOwner turns the agent's "Kind/Name" owner string into a workload.
func (c *Cluster) ParseOwner(ns, owner, pod string) Workload {
	kind, name, ok := strings.Cut(owner, "/")
	if !ok {
		return Workload{ns, "Pod", pod}
	}
	return c.Normalize(ns, kind, name)
}

// Reports returns the newest Trivy VulnerabilityReport per workload
// container. Old ReplicaSets of a Deployment keep their own reports after a
// rollout; only the latest one describes what runs now.
func (c *Cluster) Reports() []VulnReport {
	if c.reports == nil {
		return nil
	}
	objs, _ := c.reports.List(labels.Everything())
	type key struct {
		w         Workload
		container string
	}
	newest := map[key]VulnReport{}
	for _, o := range objs {
		u, ok := o.(*unstructured.Unstructured)
		if !ok {
			continue
		}
		r, ok := c.parseReport(u)
		if !ok {
			continue
		}
		k := key{r.Workload, r.Container}
		if prev, ok := newest[k]; !ok || r.Updated > prev.Updated {
			newest[k] = r
		}
	}
	out := make([]VulnReport, 0, len(newest))
	for _, r := range newest {
		out = append(out, r)
	}
	return out
}

func (c *Cluster) parseReport(u *unstructured.Unstructured) (VulnReport, bool) {
	l := u.GetLabels()
	ns := l["trivy-operator.resource.namespace"]
	kind := l["trivy-operator.resource.kind"]
	name := l["trivy-operator.resource.name"]
	if ns == "" || kind == "" || name == "" {
		return VulnReport{}, false
	}
	var body struct {
		Report struct {
			Artifact struct {
				Repository string `json:"repository"`
				Tag        string `json:"tag"`
			} `json:"artifact"`
			UpdateTimestamp string          `json:"updateTimestamp"`
			Vulnerabilities []Vulnerability `json:"vulnerabilities"`
		} `json:"report"`
	}
	raw, err := json.Marshal(u.Object)
	if err != nil || json.Unmarshal(raw, &body) != nil {
		return VulnReport{}, false
	}
	img := body.Report.Artifact.Repository
	if t := body.Report.Artifact.Tag; t != "" {
		img += ":" + t
	}
	return VulnReport{
		Workload:  c.Normalize(ns, kind, name),
		Container: l["trivy-operator.container.name"],
		Image:     img,
		Updated:   body.Report.UpdateTimestamp,
		Vulns:     body.Report.Vulnerabilities,
	}, true
}
