//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"

	"shield/agent/internal/capture"
	"shield/agent/internal/enforce"
	"shield/agent/internal/metrics"
	"shield/agent/internal/podmap"
	"shield/agent/internal/policy"
	"shield/agent/internal/recorder"
	"shield/agent/internal/report"
)

// profileTable maps kernel profile IDs to names and capture settings; the
// sync loop writes it, the violation reader reads it.
type profileTable struct {
	mu      sync.RWMutex
	names   map[uint32]string
	capture map[uint32]bool
}

func (t *profileTable) set(p policy.Profile) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.names[p.ID] = p.Namespace + "/" + p.Name
	t.capture[p.ID] = p.Capture
}

func (t *profileTable) name(id uint32) string {
	if id == enforce.QuarantineID {
		return "quarantine"
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.names[id]
}

func (t *profileTable) capturing(id uint32) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.capture[id]
}

// recordEvery limits attack records to one per pod in this window; later
// violations still report, without the record.
const recordEvery = time.Minute

// syncEvery bounds how long a new pod runs before its profile applies.
const syncEvery = 3 * time.Second

// runEnforcement keeps the kernel maps in step with BehaviorProfiles and
// reports violations. It returns when ctx ends.
func runEnforcement(ctx context.Context, log *slog.Logger, dyn dynamic.Interface, probe *enforce.Probe,
	resolver *podmap.Resolver, agg *report.Aggregator, node string, rec *recorder.Recorder, capt *capture.Probe, allowFreeze bool) {

	f := dynamicinformer.NewDynamicSharedInformerFactory(dyn, 0)
	lister := f.ForResource(policy.GVR).Lister()
	f.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), f.ForResource(policy.GVR).Informer().HasSynced) {
		log.Error("BehaviorProfile informer did not sync; is the CRD installed?")
		return
	}

	tab := &profileTable{names: map[uint32]string{}, capture: map[uint32]bool{}}
	go readViolations(ctx, log, probe, resolver, agg, node, rec, tab)

	frozen := map[string]string{} // pod UID -> cgroup dir we froze
	t := time.NewTicker(syncEvery)
	defer t.Stop()
	for {
		objs, _ := lister.List(labels.Everything())
		var profiles []policy.Profile
		for _, o := range objs {
			if u, ok := o.(*unstructured.Unstructured); ok {
				if p, ok := policy.Parse(u); ok {
					profiles = append(profiles, p)
					tab.set(p)
				}
			}
		}

		_ = resolver.Scan() // pick up pods and containers started since the last sync
		d := enforce.NewDesired()
		captureSet := map[uint64]bool{}
		for _, a := range policy.Assign(profiles, resolver.Pods()) {
			id := a.Profile.ID
			if a.Profile.Capture {
				for _, cg := range resolver.CgroupsOf(string(a.Pod.UID)) {
					captureSet[cg] = true
				}
			}
			for _, path := range a.Profile.Exec {
				d.Exec[enforce.AllowKey{ProfileID: id, Hash: enforce.HashPath(path)}] = true
			}
			for _, pair := range a.Profile.ExecFile {
				enforce.AddExecFile(d.ExecFile, id, pair)
			}
			for _, path := range a.Profile.Decoys {
				d.Decoys[enforce.AllowKey{ProfileID: id, Hash: enforce.HashPath(path)}] = true
			}
			for _, dir := range a.Profile.Write {
				d.Write[enforce.AllowKey{ProfileID: id, Hash: enforce.HashDir(dir)}] = true
			}
			for _, addr := range a.Profile.Connect {
				if h, err := enforce.HashAddr(addr); err == nil {
					d.Connect[enforce.AllowKey{ProfileID: id, Hash: h}] = true
				}
			}
			for cg, ctr := range resolver.ContainersByCgroup(string(a.Pod.UID)) {
				d.Cgroups[cg] = enforce.Policy{ProfileID: id, Mode: enforce.ModeName(a.Mode), StartSec: policy.StartSec(a.Pod, ctr), Decoys: len(a.Profile.Decoys) > 0}
			}
		}
		freeze := map[string]bool{}
		for _, p := range resolver.Pods() {
			q, fr := policy.Quarantined(p)
			if !q || p.Status.Phase != "Running" {
				continue
			}
			for _, cg := range resolver.CgroupsOf(string(p.UID)) {
				// StartSec far ahead: report refused programs as exec, not new-executable
				d.Cgroups[cg] = enforce.Policy{ProfileID: enforce.QuarantineID, Mode: enforce.ModeBlock, StartSec: math.MaxInt64}
			}
			if fr {
				freeze[string(p.UID)] = true
			}
		}
		if err := probe.Apply(d); err != nil {
			log.Warn("apply policy", "err", err)
		}
		syncFreeze(log, resolver, freeze, frozen, allowFreeze)
		if capt != nil {
			if err := capt.SetCgroups(captureSet); err != nil {
				log.Warn("apply capture set", "err", err)
			}
		}

		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-resolver.Changed(): // a new pod: apply its profile now, not at the next tick
		}
	}
}

// syncFreeze freezes the cgroups of pods in want and thaws pods that left
// it (released, or no longer quarantined). cgroup v2 freezing stops every
// process of the pod, including ones started later, until thawed.
func syncFreeze(log *slog.Logger, resolver *podmap.Resolver, want map[string]bool, frozen map[string]string, allow bool) {
	for uid := range want {
		if _, ok := frozen[uid]; ok {
			continue
		}
		if !allow {
			log.Warn("pod quarantine asks to freeze, but freezing is off (--allow-freeze=false)", "podUID", uid)
			frozen[uid] = ""
			continue
		}
		dir := resolver.PodDir(uid)
		if dir == "" {
			continue // cgroup not seen yet; retry next sync
		}
		if err := writeFreeze(dir, true); err != nil {
			log.Warn("freeze pod", "podUID", uid, "err", err)
			continue
		}
		frozen[uid] = dir
		log.Info("froze quarantined pod", "podUID", uid, "cgroup", dir)
		metrics.Default.Inc("shield_agent_freezes_total", "Quarantined pods frozen.")
	}
	for uid, dir := range frozen {
		if want[uid] {
			continue
		}
		delete(frozen, uid)
		if dir == "" || !resolver.Alive(uid) {
			continue
		}
		if err := writeFreeze(dir, false); err != nil {
			log.Warn("thaw pod", "podUID", uid, "err", err)
			continue
		}
		log.Info("thawed pod", "podUID", uid, "cgroup", dir)
	}
}

func writeFreeze(dir string, on bool) error {
	v := "0"
	if on {
		v = "1"
	}
	return os.WriteFile(filepath.Join(dir, "cgroup.freeze"), []byte(v), 0)
}

func readViolations(ctx context.Context, log *slog.Logger, probe *enforce.Probe, resolver *podmap.Resolver,
	agg *report.Aggregator, node string, rec *recorder.Recorder, tab *profileTable) {
	out := json.NewEncoder(os.Stdout)
	lastRecord := map[string]time.Time{} // pod UID -> last attack record
	for {
		v, err := probe.Read()
		if errors.Is(err, enforce.ErrClosed) || ctx.Err() != nil {
			return
		}
		if err != nil {
			log.Warn("read violation", "err", err)
			continue
		}
		info := resolver.Lookup(v.CgroupID, v.CgroupName, v.CgroupParent)
		action, mode := "would-deny", "watch"
		if v.Denied {
			action, mode = "denied", "block"
		}
		switch {
		case v.Kind == enforce.KindDecoy:
			action, mode = "decoy-opened", modeName(v.Mode)
		case v.ProfileID == enforce.QuarantineID:
			mode = "quarantine"
		}
		r := report.Violation{
			Time: time.Now().UTC(), Node: node, Namespace: info.Namespace, Pod: info.Pod, Owner: info.Owner,
			Container: info.Container, Profile: tab.name(v.ProfileID), Mode: mode, Action: action,
			Kind: enforce.KindName(v.Kind), Path: v.Target, Comm: v.Comm, PID: v.PID,
		}
		rec.AddEvent(info.PodUID, recorder.Event{Time: r.Time, Kind: "violation", Detail: action + " " + r.Kind + " " + r.Path + " by " + r.Comm, PID: v.PID})
		if tab.capturing(v.ProfileID) && info.PodUID != "" && r.Time.Sub(lastRecord[info.PodUID]) > recordEvery {
			lastRecord[info.PodUID] = r.Time
			snap := rec.Snapshot(info.PodUID)
			r.Record = &snap
		}
		agg.AddViolation(r)
		metrics.Default.Inc("shield_agent_violations_total", "Actions outside a profile, by result and kind.", "action", action, "kind", r.Kind)
		_ = out.Encode(struct {
			Event string `json:"event"`
			report.Violation
		}{"violation", withoutRecord(r)})
	}
}

func modeName(m uint32) string {
	switch m {
	case enforce.ModeLearn:
		return "learn"
	case enforce.ModeWatch:
		return "watch"
	case enforce.ModeBlock:
		return "block"
	}
	return "off"
}

// withoutRecord keeps the stdout log line short.
func withoutRecord(v report.Violation) report.Violation {
	v.Record = nil
	return v
}
