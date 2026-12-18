// shield-hub joins node-agent observations with Trivy Operator findings,
// classifies each CVE by reachability, writes ReachabilityReport objects,
// and serves the read-only dashboard.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"shield/hub/internal/analyze"
	"shield/hub/internal/api"
	"shield/hub/internal/attacks"
	"shield/hub/internal/auth"
	"shield/hub/internal/central"
	"shield/hub/internal/cluster"
	"shield/hub/internal/crd"
	"shield/hub/internal/events"
	"shield/hub/internal/knowledge"
	"shield/hub/internal/llm"
	"shield/hub/internal/profiles"
	"shield/hub/internal/quarantine"
	"shield/hub/internal/remediation"
	"shield/hub/internal/review"
	"shield/hub/internal/store"
	"shield/hub/internal/triage"
	"shield/hub/web"
)

func main() {
	addr := flag.String("listen", ":8080", "HTTP listen address")
	kubeconfig := flag.String("kubeconfig", "", "kubeconfig for running outside the cluster")
	reportEvery := flag.Duration("report-interval", 30*time.Second, "how often to write ReachabilityReports; 0 disables")
	minLearning := flag.Duration("min-learning", 0, "minimum learning time before a profile may watch or block (e.g. 168h)")
	profileEvery := flag.Duration("profile-interval", 10*time.Second, "how often learning BehaviorProfiles are refreshed")
	oidcIssuer := flag.String("oidc-issuer", "", "OIDC issuer URL as browsers see it; empty disables sign-in")
	oidcInternal := flag.String("oidc-internal-url", "", "where the hub reaches the issuer, if different (e.g. in-cluster service URL)")
	oidcClientID := flag.String("oidc-client-id", "shield-hub", "OIDC client ID")
	oidcRedirect := flag.String("oidc-redirect-url", "", "https://<hub>/auth/callback")
	rolesFile := flag.String("roles", "/etc/shield/roles.json", "role mapping (admins, appTeams, defaultRole)")
	clusterName := flag.String("cluster-name", "local", "this cluster's name in multi-cluster views")
	centralURL := flag.String("central-url", "", "central hub to push snapshots to (https://...:8443); empty disables")
	centralClient := flag.String("central-client-dir", "/etc/shield/central-client", "ca.crt, tls.crt, tls.key for pushing to the central hub")
	centralListen := flag.String("central-listen", "", "accept cluster snapshots over mTLS on this address (central hub), e.g. :8443")
	centralServer := flag.String("central-server-dir", "/etc/shield/central-server", "ca.crt (clients' CA), tls.crt, tls.key for -central-listen")
	pushEvery := flag.Duration("central-interval", 30*time.Second, "how often snapshots are pushed")
	dbURL := flag.String("database-url", os.Getenv("DATABASE_URL"), "Postgres URL; empty keeps state in memory only")
	attackRetention := flag.Duration("attack-retention", 7*24*time.Hour, "delete AttackRecords older than this")
	reviewerModel := flag.String("reviewer-model", "claude-opus-5-5", "Claude model for the AI profile reviewer and triage (enabled when ANTHROPIC_API_KEY is set)")
	reviewerEffort := flag.String("reviewer-effort", "high", "reviewer effort: low, medium, high, xhigh or max")
	reviewerRedact := flag.Bool("reviewer-redact-ips", true, "replace IP addresses with labels (private, public, cloud metadata) before sending a profile to the reviewer")
	knowledgeFile := flag.String("knowledge", "", "knowledge base JSON (what eBPF can block/track, limits, actions, rating rules); empty uses the built-in one")
	triageAuto := flag.Bool("triage-auto", false, "start an AI triage by itself when a workload reports violations (costs one Claude request per triage)")
	triageCooldown := flag.Duration("triage-cooldown", 15*time.Minute, "auto triage: at most once per workload per this long")
	triageMaxHour := flag.Int("triage-max-per-hour", 20, "auto triage: at most this many triages per hour in total")
	remMinSev := flag.String("remediation-min-severity", "HIGH", "Remediation tab: track reachable findings of this severity and above (CRITICAL, HIGH, MEDIUM, LOW, or \"\" for all)")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg, err := restConfig(*kubeconfig)
	if err != nil {
		fatal(log, "kubernetes config", err)
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		fatal(log, "kubernetes client", err)
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		fatal(log, "dynamic client", err)
	}
	cl, err := cluster.Start(ctx, cs, dyn)
	if err != nil {
		fatal(log, "watch cluster", err)
	}

	st := store.New()
	var db *store.PG
	if *dbURL != "" {
		for i := 0; ; i++ { // the database may start after the hub
			if db, err = store.OpenPG(ctx, *dbURL); err == nil || i == 30 {
				break
			}
			log.Warn("postgres not ready", "err", err)
			time.Sleep(2 * time.Second)
		}
		if err != nil {
			fatal(log, "postgres", err)
		}
		defer db.Close()
		a, o, v, err := st.Restore(ctx, db)
		if err != nil {
			fatal(log, "restore from postgres", err)
		}
		st.Attach(db)
		log.Info("restored state from postgres", "agents", a, "observations", o, "violations", v)
	}
	ar := &attacks.Store{Dyn: dyn, Cluster: cl}
	pm := &profiles.Manager{Dyn: dyn, Cluster: cl, Store: st, MinLearning: *minLearning}
	go func() { // forget observations of pods gone for an hour
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				alive := map[string]bool{}
				for _, p := range cl.Pods() {
					alive[string(p.UID)] = true
				}
				if n := st.Prune(alive, time.Now().Add(-time.Hour)); n > 0 {
					log.Info("pruned observations of deleted pods", "count", n)
				}
				if n, err := ar.Prune(ctx, time.Now().Add(-*attackRetention)); err != nil {
					log.Warn("prune AttackRecords", "err", err)
				} else if n > 0 {
					log.Info("pruned old AttackRecords", "count", n)
				}
			}
		}
	}()
	go func() {
		t := time.NewTicker(*profileEvery)
		defer t.Stop()
		for {
			if err := pm.Reconcile(ctx, time.Now()); err != nil {
				log.Warn("reconcile BehaviorProfiles", "err", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()

	rem := remediation.New()
	rem.MinSeverity = strings.ToUpper(*remMinSev)
	if db != nil {
		if b, err := db.LoadDoc(ctx, "remediation"); err != nil {
			log.Warn("load remediation state", "err", err)
		} else if b != nil {
			if err := rem.Restore(b); err != nil {
				log.Warn("restore remediation state", "err", err)
			}
		}
	}
	srv := &api.Server{Store: st, Cluster: cl, Profiles: pm, Events: &events.Recorder{CS: cs}, Attacks: ar,
		Quarantine: &quarantine.Manager{Dyn: dyn}, Remediation: rem, Web: web.FS(), ClusterName: *clusterName}
	kb, err := knowledge.Load(*knowledgeFile)
	if err != nil {
		fatal(log, "knowledge base", err)
	}
	srv.Knowledge = kb
	if os.Getenv("ANTHROPIC_API_KEY") != "" {
		tr := &triage.Triager{LLM: &llm.Client{API: anthropic.NewClient(), Model: *reviewerModel, Effort: *reviewerEffort}, KB: kb,
			RedactIPs: *reviewerRedact, Auto: *triageAuto, Cooldown: *triageCooldown, MaxAutoPerHour: *triageMaxHour}
		if db != nil {
			if b, err := db.LoadDoc(ctx, "triages"); err != nil {
				log.Warn("load AI triages", "err", err)
			} else if b != nil {
				if err := tr.Restore(b); err != nil {
					log.Warn("restore AI triages", "err", err)
				}
			}
			go every(ctx, 10*time.Second, func() {
				if b, changed, err := tr.Marshal(); err != nil {
					log.Warn("AI triages state", "err", err)
				} else if changed {
					sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
					if err := db.SaveDoc(sctx, "triages", b); err != nil {
						log.Warn("save AI triages", "err", err)
					}
					cancel()
				}
			})
		}
		srv.Triager = tr
		log.Info("AI triage enabled", "model", *reviewerModel, "auto", *triageAuto, "knowledge", kb.Version)
	}
	if os.Getenv("ANTHROPIC_API_KEY") != "" {
		rv := &review.Reviewer{LLM: &llm.Client{API: anthropic.NewClient(), Model: *reviewerModel, Effort: *reviewerEffort}, RedactIPs: *reviewerRedact}
		if db != nil {
			if b, err := db.LoadDoc(ctx, "reviews"); err != nil {
				log.Warn("load AI reviews", "err", err)
			} else if b != nil {
				if err := rv.Restore(b); err != nil {
					log.Warn("restore AI reviews", "err", err)
				}
			}
			go every(ctx, 10*time.Second, func() {
				if b, changed, err := rv.Marshal(); err != nil {
					log.Warn("AI reviews state", "err", err)
				} else if changed {
					sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
					if err := db.SaveDoc(sctx, "reviews", b); err != nil {
						log.Warn("save AI reviews", "err", err)
					}
					cancel()
				}
			})
		}
		srv.Reviewer = rv
		log.Info("AI profile reviewer enabled", "model", *reviewerModel, "effort", *reviewerEffort, "redactIPs", *reviewerRedact)
	} else {
		log.Info("AI profile reviewer disabled: ANTHROPIC_API_KEY not set")
	}
	go every(ctx, 10*time.Second, func() { // issue lifecycle, persisted when it changed
		srv.RemediationTick(time.Now().UTC())
		if b, changed, err := rem.Marshal(); err != nil {
			log.Warn("remediation state", "err", err)
		} else if changed && db != nil {
			sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if err := db.SaveDoc(sctx, "remediation", b); err != nil {
				log.Warn("save remediation state", "err", err)
			}
			cancel()
		}
	})
	local := func() central.Snapshot {
		return central.Build(*clusterName, analyze.Build(cl, st, pm.ModesByWorkload(), time.Now().UTC()), st.Violations())
	}

	// Central hub: receive snapshots from cluster hubs over mTLS.
	if *centralListen != "" {
		var persist central.Persister
		if db != nil {
			persist = db
		}
		rcv, err := central.NewReceiver(ctx, persist)
		if err != nil {
			fatal(log, "central receiver", err)
		}
		tlsCfg, err := central.ServerTLS(*centralServer+"/ca.crt", *centralServer+"/tls.crt", *centralServer+"/tls.key")
		if err != nil {
			fatal(log, "central TLS", err)
		}
		srv.Central = rcv
		cs := &http.Server{Addr: *centralListen, Handler: rcv.Handler(), TLSConfig: tlsCfg, ReadHeaderTimeout: 10 * time.Second}
		go func() { <-ctx.Done(); _ = cs.Close() }()
		go func() {
			if err := cs.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				fatal(log, "central listener", err)
			}
		}()
		go every(ctx, *pushEvery, func() { rcv.Put(local()) }) // this hub's own cluster
		log.Info("central hub: accepting cluster snapshots", "addr", *centralListen)
	}

	// Cluster hub: push snapshots to the central hub.
	if *centralURL != "" {
		p, err := central.NewPusher(strings.TrimRight(*centralURL, "/"), *clusterName,
			*centralClient+"/ca.crt", *centralClient+"/tls.crt", *centralClient+"/tls.key")
		if err != nil {
			fatal(log, "central client", err)
		}
		go every(ctx, *pushEvery, func() {
			if err := p.Push(ctx, local()); err != nil {
				log.Warn("push snapshot to central hub", "err", err)
			}
		})
		log.Info("pushing snapshots to central hub", "url", *centralURL, "cluster", *clusterName)
	}
	var guard *auth.Auth
	if *oidcIssuer != "" {
		pol, err := auth.LoadPolicy(*rolesFile)
		if err != nil {
			fatal(log, "roles", err)
		}
		guard, err = auth.New(ctx, auth.Config{
			Issuer: *oidcIssuer, InternalURL: *oidcInternal, ClientID: *oidcClientID,
			ClientSecret: os.Getenv("OIDC_CLIENT_SECRET"), RedirectURL: *oidcRedirect,
			SessionKey: []byte(os.Getenv("SESSION_KEY")), Policy: pol, AgentToken: os.Getenv("AGENT_TOKEN"),
		})
		if err != nil {
			fatal(log, "oidc", err)
		}
		log.Info("sign-in enabled", "issuer", *oidcIssuer, "admins", len(pol.Admins), "appTeams", len(pol.AppTeams))
	} else {
		guard = auth.NewAgentOnly(os.Getenv("AGENT_TOKEN"))
		log.Warn("sign-in disabled: the dashboard and API are open to anyone who can reach the hub")
	}
	if os.Getenv("AGENT_TOKEN") == "" {
		log.Warn("AGENT_TOKEN not set: anyone who can reach the hub can post observations")
	}
	httpSrv := &http.Server{Addr: *addr, Handler: guard.Wrap(srv.Handler()), ReadHeaderTimeout: 10 * time.Second}

	if *reportEvery > 0 {
		go func() {
			w := crd.NewWriter(dyn)
			t := time.NewTicker(*reportEvery)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					n, err := w.Write(ctx, analyze.Build(cl, st, pm.ModesByWorkload(), time.Now().UTC()))
					if err != nil {
						log.Warn("write ReachabilityReports", "err", err)
					} else if n > 0 {
						log.Info("wrote ReachabilityReports", "count", n)
					}
				}
			}
		}()
	}

	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdown)
	}()
	log.Info("shield-hub listening", "addr", *addr)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fatal(log, "http server", err)
	}
}

// every runs f now and then every d until ctx ends.
func every(ctx context.Context, d time.Duration, f func()) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		f()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func restConfig(kubeconfig string) (*rest.Config, error) {
	if kubeconfig != "" {
		return clientcmd.BuildConfigFromFlags("", kubeconfig)
	}
	return rest.InClusterConfig()
}

func fatal(log *slog.Logger, msg string, err error) {
	log.Error(msg, "err", err)
	os.Exit(1)
}
