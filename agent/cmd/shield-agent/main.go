//go:build linux

// shield-agent runs on every node (DaemonSet). It traces process executions
// and code loads (libraries, binaries, jars) with eBPF, tags each with the
// pod it came from, and reports them to the hub for reachability analysis.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"shield/agent/internal/capture"
	"shield/agent/internal/enforce"
	"shield/agent/internal/execprobe"
	"shield/agent/internal/funcprobe"
	"shield/agent/internal/loadprobe"
	"shield/agent/internal/metrics"
	"shield/agent/internal/podmap"
	"shield/agent/internal/recorder"
	"shield/agent/internal/report"
)

type execRecord struct {
	Time     time.Time `json:"time"`
	Event    string    `json:"event"`
	Node     string    `json:"node"`
	CgroupID uint64    `json:"cgroupID"`
	PID      uint32    `json:"pid"`
	PPID     uint32    `json:"ppid"`
	UID      uint32    `json:"uid"`
	Comm     string    `json:"comm"`
	Filename string    `json:"filename"`
	podmap.Info
}

func main() {
	cgroupRoot := flag.String("cgroup-root", "/host/cgroup", "node cgroup v2 tree, mounted from /sys/fs/cgroup")
	podsOnly := flag.Bool("pods-only", true, "drop exec log lines from host processes")
	logExec := flag.Bool("log-exec", true, "print one JSON line per exec on stdout")
	hubURL := flag.String("hub-url", "", "hub base URL; empty disables reporting")
	allowFreeze := flag.Bool("allow-freeze", false, "freeze quarantined pods that ask for it (writes cgroup.freeze; needs the cgroup tree mounted read-write)")
	enforceOn := flag.Bool("enforce", true, "load the BPF LSM exec allowlist (needs the BPF LSM and CAP_MAC_ADMIN)")
	funcTargets := flag.String("function-targets", "/etc/shield/functions.json", "JSON list of vulnerable functions to trace with uprobes")
	taskRoot := flag.String("container-tasks", "/host/containerd-tasks/k8s.io", "containerd task directory holding <container id>/rootfs")
	metricsAddr := flag.String("metrics-listen", ":9090", "Prometheus /metrics listen address; empty disables")
	flushEvery := flag.Duration("flush-interval", 15*time.Second, "how often to send observations to the hub")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	node := os.Getenv("NODE_NAME")
	if node == "" {
		fatal(log, "NODE_NAME is not set (downward API spec.nodeName)", nil)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg, err := rest.InClusterConfig()
	if err != nil {
		fatal(log, "in-cluster config", err)
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		fatal(log, "kubernetes client", err)
	}

	resolver := podmap.New(*cgroupRoot)
	if err := resolver.Scan(); err != nil {
		log.Warn("initial cgroup scan", "err", err)
	}
	if err := resolver.WatchPods(ctx, cs, node); err != nil {
		fatal(log, "watch pods", err)
	}

	agg := report.NewAggregator()
	agg.ContainerName = resolver.ContainerName
	rec := recorder.New() // per-pod recent events + requests for attack records
	features := map[string]bool{}

	execs, err := execprobe.Open()
	if err != nil {
		fatal(log, "open exec probe", err)
	}
	features["exec"] = true

	// Load tracking is optional: without it the agent still reports execs.
	loads, err := loadprobe.Open()
	if err != nil {
		log.Warn("load tracking disabled", "err", err)
	} else {
		features["loads"] = true
	}

	// Enforcement is optional too: it needs the BPF LSM and CAP_MAC_ADMIN.
	var enforcer *enforce.Probe
	if *enforceOn {
		if enforcer, err = enforce.Open(); err != nil {
			log.Warn("enforcement disabled", "err", err)
			enforcer = nil
		} else {
			features["enforce"] = true
		}
	}

	// Function tracing is optional: it needs targets and the container
	// root filesystems mounted from the node.
	var funcs *funcprobe.Probe
	if targets, err := funcprobe.LoadTargets(*funcTargets); err != nil {
		log.Warn("function tracing disabled", "err", err)
	} else if len(targets) > 0 {
		if funcs, err = funcprobe.Open(funcprobe.Sites(targets), *taskRoot); err != nil {
			log.Warn("function tracing disabled", "err", err)
			funcs = nil
		} else {
			features["functions"] = true
			log.Info("function tracing", "sites", len(targets), "uprobe_multi", funcs.Multi())
		}
	}

	// Request capture is optional; it only runs for profiles with capture on.
	var capt *capture.Probe
	if enforcer != nil {
		if capt, err = capture.Open(); err != nil {
			log.Warn("request capture disabled", "err", err)
			capt = nil
		} else {
			features["capture"] = true
		}
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-ctx.Done()
		execs.Close() // unblocks Read
		if loads != nil {
			loads.Close()
		}
		if funcs != nil {
			funcs.Close()
		}
		if capt != nil {
			capt.Close()
		}
		if enforcer != nil {
			enforcer.Close()
		}
	}()

	if loads != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				ev, err := loads.Read()
				if errors.Is(err, loadprobe.ErrClosed) {
					return
				}
				if err != nil {
					log.Warn("read load event", "err", err)
					continue
				}
				info := resolver.Lookup(ev.CgroupID, ev.CgroupName, ev.CgroupParent)
				now := time.Now().UTC()
				agg.Add(info, string(ev.Kind), ev.Name, now)
				metrics.Default.Inc("shield_agent_events_total", "First-time observations reported by the kernel, by kind.", "kind", string(ev.Kind))
				if ev.Name != "" {
					rec.AddEvent(info.PodUID, recorder.Event{Time: now, Kind: string(ev.Kind), Detail: ev.Name, PID: ev.PID})
				}
			}
		}()
	}

	if funcs != nil {
		wg.Add(2)
		go func() {
			defer wg.Done()
			runFunctionSync(ctx, log, funcs, resolver)
		}()
		go func() {
			defer wg.Done()
			for {
				ev, err := funcs.Read()
				if errors.Is(err, funcprobe.ErrClosed) {
					return
				}
				if err != nil {
					log.Warn("read function event", "err", err)
					continue
				}
				info := resolver.Lookup(ev.CgroupID, ev.CgroupName, ev.CgroupParent)
				agg.Add(info, "func", ev.Name, time.Now().UTC())
				metrics.Default.Inc("shield_agent_events_total", "First-time observations reported by the kernel, by kind.", "kind", "func")
				rec.AddEvent(info.PodUID, recorder.Event{Time: time.Now().UTC(), Kind: "func", Detail: ev.Name, PID: ev.PID})
				log.Info("vulnerable function called", "function", ev.Name, "namespace", info.Namespace, "pod", info.Pod, "pid", ev.PID)
			}
		}()
	}

	if enforcer != nil {
		dyn, err := dynamic.NewForConfig(cfg)
		if err != nil {
			fatal(log, "dynamic client", err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			runEnforcement(ctx, log, dyn, enforcer, resolver, agg, node, rec, capt, *allowFreeze)
		}()
	}

	if capt != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				c, err := capt.Read()
				if errors.Is(err, capture.ErrClosed) {
					return
				}
				if err != nil {
					log.Warn("read capture", "err", err)
					continue
				}
				info := resolver.Lookup(c.CgroupID, c.CgroupName, c.CgroupParent)
				rec.AddRead(info.PodUID, c.PID, c.FD, c.Time, c.Data)
				metrics.Default.Add("shield_agent_captured_bytes_total", "Inbound socket bytes captured for the attack recorder.", float64(len(c.Data)))
			}
		}()
	}

	if *hubURL != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sendLoop(ctx, log, agg, rec, resolver.Alive, report.Sender{URL: strings.TrimRight(*hubURL, "/"), Token: os.Getenv("HUB_TOKEN"), Client: &http.Client{Timeout: 10 * time.Second}},
				report.Batch{Node: node, Kernel: kernelRelease(), AgentStart: time.Now().UTC(), Features: features}, *flushEvery)
		}()
	}

	if *metricsAddr != "" {
		metrics.Default.OnScrape(func(set func(string, string, string, float64, ...string)) {
			set("shield_agent_pods", "Pods on this node.", "gauge", float64(len(resolver.Pods())))
			if funcs != nil {
				set("shield_agent_uprobes_attached", "Uprobes set on vulnerable functions.", "gauge", float64(funcs.Attached()))
			}
			for f, on := range features {
				v := 0.0
				if on {
					v = 1
				}
				set("shield_agent_feature", "Agent features that loaded (1) or not.", "gauge", v, "feature", f)
			}
		})
		mux := http.NewServeMux()
		mux.Handle("GET /metrics", metrics.Default.Handler())
		srv := &http.Server{Addr: *metricsAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		go func() { <-ctx.Done(); _ = srv.Close() }()
		go func() {
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Warn("metrics server", "err", err)
			}
		}()
	}

	log.Info("shield-agent started", "node", node, "features", features, "hub", *hubURL)

	out := json.NewEncoder(os.Stdout)
	for {
		ev, err := execs.Read()
		if errors.Is(err, execprobe.ErrClosed) {
			break
		}
		if err != nil {
			log.Warn("read exec event", "err", err)
			continue
		}
		now := time.Now().UTC()
		info := resolver.Lookup(ev.CgroupID, ev.CgroupName, ev.CgroupParent)
		agg.Add(info, "exec", ev.Filename, now)
		if ev.File != "" {
			agg.Add(info, "execFile", enforce.ExecFile(ev.Filename, ev.File), now)
		}
		metrics.Default.Inc("shield_agent_events_total", "First-time observations reported by the kernel, by kind.", "kind", "exec")
		rec.AddEvent(info.PodUID, recorder.Event{Time: now, Kind: "exec", Detail: ev.Comm + " " + ev.Filename, PID: ev.PID})
		if !*logExec || (*podsOnly && info.PodUID == "") {
			continue
		}
		_ = out.Encode(execRecord{
			Time: now, Event: "exec", Node: node,
			CgroupID: ev.CgroupID, PID: ev.PID, PPID: ev.PPID, UID: ev.UID,
			Comm: ev.Comm, Filename: ev.Filename, Info: info,
		})
	}
	wg.Wait()
	log.Info("shield-agent stopped")
}

func sendLoop(ctx context.Context, log *slog.Logger, agg *report.Aggregator, rec *recorder.Recorder, alive func(string) bool, s report.Sender, hb report.Batch, every time.Duration) {
	const fullEvery = 10 // flushes between full resyncs
	t := time.NewTicker(every)
	defer t.Stop()
	for n := 0; ; n++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			full := n%fullEvery == 0
			if err := agg.Flush(ctx, s, hb, full); err != nil {
				metrics.Default.Inc("shield_agent_hub_sends_total", "Batches sent to the hub.", "result", "error")
				log.Warn("send to hub", "err", err)
				continue
			}
			metrics.Default.Inc("shield_agent_hub_sends_total", "Batches sent to the hub.", "result", "ok")
			if full {
				agg.Prune(alive)
				rec.Prune(alive)
			}
		}
	}
}

// runFunctionSync keeps uprobes on the configured functions in every
// running container on this node.
func runFunctionSync(ctx context.Context, log *slog.Logger, p *funcprobe.Probe, r *podmap.Resolver) {
	// Often: a crashed container cannot be cleaned up while a uprobe holds a
	// file in its root filesystem, so detach soon after it dies.
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	p.Alive = r.ContainerAlive
	reported := map[string]bool{}
	for {
		_ = r.Scan() // cgroup directories of new containers, for Alive
		for _, err := range p.Sync(r.Pods()) {
			if !reported[err.Error()] {
				reported[err.Error()] = true
				log.Warn("attach function probe", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func kernelRelease() string {
	var u syscall.Utsname
	if err := syscall.Uname(&u); err != nil {
		return ""
	}
	b := make([]byte, 0, len(u.Release))
	for _, c := range u.Release {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}

func fatal(log *slog.Logger, msg string, err error) {
	log.Error(msg, "err", err)
	os.Exit(1)
}
