# eBPF Kubernetes Shield — Findings and Implementation Plan

As of 2026-11-30. Companion to the shared plan doc:
https://claude.ai/artifact/7FkU19pwfTVB9DJLHXxaQF

This file records everything decided so far: where the PoC stands, what
shirudo is and how it compares, the enterprise gaps, the decision to drop
Frida, the eBPF feature picks, and the implementation plan.

---

## 1. Current status of the PoC (`poc/`)

### Guard demo — done (2026-11-28, `poc/RESULTS.md`)
Frida injected a WASM guard (Wasmtime) into live, unmodified processes and
blocked the vulnerable call without restart, while legitimate calls passed:

| Language | CVE | Result |
|---|---|---|
| C++ | zlib CVE-2022-37434 (gzip EXTRA field) | malicious gzip DENY, service stays alive |
| Rust | RUSTSEC-2025-0109 shape | n=16 DENY, no corruption |
| Go (cgo seam) | archive/zip CVE-2025-61728 | count=100000 DENY instantly |

### Kubernetes attack tests (Phase A) — 4 pass
| Case | Cluster | Evidence |
|---|---|---|
| CVE-2017-5638 Struts2 S2-045 | kind + minikube | ran `id` as root |
| CVE-2014-6271 Shellshock | kind + minikube | dumped `/etc/passwd` |
| CVE-2017-18342 PyYAML | minikube | `uid=0(root)` |
| `tests/consequence/memory-crash` | minikube | pod restart 0→1 (consequence-sim, not a CVE proof) |

### In progress / not built
- `tests/cases/CVE-2022-37434`: only `build/` has files; `attack/`, `k8s/`, `case.env` missing; not in `run_all.sh`.
- `tests/harness/verify_guard.sh` (Phase B, guard on) is a stub.
- Not built: operator, node agent, signing, canary rollout, metrics.

### CVE catalog
- `poc/tests/test_catalog.csv` — 38,005 container-relevant CVEs (2015–2025).
- Raw sources: `poc/cve-analysis/all_cves_full.csv`, `all_cves.csv`, `container_side.csv`, `server_side.csv`.
- Test paths: 7,707 real-exploit, 30,298 consequence-sim, ~12,009 need manual triage (no usable CWE).
- Only `case_built=yes` rows have real `attack_how` / `verify_how`.

---

## 2. Testing and verifying at scale

### Running tests for all CVEs
1. Make `harness/run_all.sh` auto-discover every dir with `case.env`; write PASS/FAIL back to the catalog.
2. Build one case per product version, not per CVE.
3. Bulk-import vulhub (~8,151 CVEs) into case dirs with a generator.
4. Add `privesc/` and `info-disclosure/` consequence templates.
5. Run in parallel, one namespace per case, with a concurrency cap.
6. Finish `verify_guard.sh` so every case runs without and with the guard.

Integrity rule: a consequence-sim PASS proves the impact class is contained,
not that the specific CVE is exploitable or guarded.

### What "guard works" means (four conditions, all required)
1. Attack lands with the guard off (control).
2. Attack fails with the guard on (same oracle as Phase A).
3. Benign traffic still works with the guard on.
4. The guard itself logged DENY.

Extra checks: mutated payloads, fail-safe (broken guard ⇒ deny), and
remove-guard ⇒ attack works again.

### Verifying 30k+ CVEs
Full per-CVE proof is impossible without real exploits. Report a coverage
level per CVE instead:
- **Verified** — real exploit, guard blocks it, benign passes.
- **Impact-contained** — only the consequence template was tested.
- **Unverified** — no guard or no trigger yet.

Scale by grouping CVEs by vulnerable function, generating guards from the
upstream fix, and running the four-part check on every case that has both.

---

## 3. shirudo (github.com/shirudo-dev/shirudo) — review

Reviewed at commit `dbdb125` (2026-11-27), ~55k lines of C, pre-release.

### What it is
A BPF security platform: only signed in-kernel loaders may load BPF;
operators ship signed "upatches"; the TPM records every load; `shirudo
attest` produces signed evidence. Delivery is pull-based from OCI.

### Guard mechanisms
| Mechanism | Blocks? | Notes |
|---|---|---|
| BPF LSM hooks (`lsm/socket_create`, `file_open`, …) | Yes (`-EACCES`/`-EPERM`) | Main enforcement path |
| `fmod_ret`, kprobe + `bpf_override_return` | Yes | Override needs `CONFIG_BPF_KPROBE_OVERRIDE` |
| uprobes on app functions | No — observe only | Used only in `testing/fixtures/` |
| Java agents (`type = "java"`) | Yes, in the JVM | Byte Buddy `premain` only; loaded via `JAVA_TOOL_OPTIONS` in `/run/environment.d`; JVM restart needed; containers don't see it automatically |
| Python / bash / Node | No | — |

Sample upatches: `kernel-cve` (3 of 4 are detectors; manifest marks them
`source_derived_unvalidated`; the AF_ALG mitigation refuses every AF_ALG
socket), `app-sandbox` (post-exploit containment, does not close the hole),
`java-sql-inj`, `java-base64`, `kernel-obs`.

### Kubernetes support
None native: no Helm chart, DaemonSet, operator or CRDs. It runs on the
node host (docs: "Run shirudo commands on the host, not in a container")
and protects every pod on that node. Limits on real clusters:
- Needs shirudo's patched kernel (`7.2.0-shirudo-7.2`) + TPM 2.0 — custom node images only; not GKE COS or Bottlerocket.
- BPF-based CNIs (Cilium, Calico eBPF) cannot run on an enforcing node.
- cgroup v2 device programs from container runtimes are refused — test the runtime.
- Rules match paths and CIDRs, not pod labels or namespaces.

### Comparison with the PoC
| | PoC (Frida + WASM) | shirudo |
|---|---|---|
| Blocks at | the vulnerable native function, in-process | kernel hooks; JVM via agent |
| Precision | only the bad input | often coarse (whole feature or post-exploit) |
| Restart | none | none for BPF; JVM restart for Java |
| Signing | none (`Module::from_file`, no check) | CMS / ML-DSA-87, kernel keyring |
| Tamper resistance | none (in target's address space) | boot-time guards, sealed state |
| Proof of what's loaded | none | TPM register + attest |
| Requirements | Linux + `CAP_SYS_PTRACE` | patched kernel + TPM 2.0 |

PoC weak spots found: no signature check on `guard.wasm`; one hook per
process; fixed `(pointer, uint32)` signature; new Wasmtime instance per
call; Frida session must stay alive; policies hard-coded by `fn_id`.
Good: ERROR is treated as DENY (fail-safe).

### Contributing to shirudo
- Features/design changes must start as a GitHub issue or `#ideas-design` Zulip post (CONTRIBUTING rule 8).
- Authors must understand and defend every line or get banned (rules 2–3); human `Signed-off-by` only (rule 5).
- Kubernetes operator/DaemonSet conflicts with shirudo's "agentless, no daemon" design → keep K8s work in this repo.
- Best first PR candidate: a Java upatch for CVE-2017-5638 (Struts), using the existing `type = "java"`, proven with our Phase A/B case.
- A WASM in-process guard type should be proposed as an issue first.

---

## 4. Enterprise gaps (Kubernetes focus)

| Area | Gap |
|---|---|
| Deployment | No operator, no DaemonSet, no Helm/GitOps, no multi-cluster control plane |
| Privileges | Agent needs elevated caps; Pod Security / Kyverno / Gatekeeper will flag it; GKE Autopilot and EKS Fargate refuse privileged DaemonSets |
| Pod lifecycle | New pods (restart, HPA, rollout, node replacement) must be covered automatically; guards must be pinned to image digest + build ID |
| Targeting | Select by namespace, labels, image digest; link to Trivy/Wiz findings; show coverage per workload |
| Safe rollout | learn → watch → canary → block; automatic rollback; kill switch per policy/namespace |
| Platform fit | Service-mesh sidecars, stripped/distroless images (no symbols), arm64 nodes |
| Observability | Prometheus metrics, Kubernetes Events on DENY, SIEM export, audit log |
| Org | Change control for production, ownership of guards, competition (Tetragon, Falco, KubeArmor, Sysdig, Oligo, Contrast) |

---

## 5. Decision: drop Frida, eBPF only (2026-11-29)

Why: Frida needs ptrace into pods, looks like malware to EDR, and loses
hooks on every pod restart.

Gained: no injection; covers every language at the kernel; new pods
covered without re-attach; pod-aware via cgroup ID.

Lost: uprobes can read arguments but cannot skip the vulnerable call.
Workarounds: detect in a uprobe → mark the task in a BPF map → LSM refuses
its next exec/connect/open; or `bpf_send_signal(SIGKILL)`; kernel CVEs via
LSM or `bpf_override_return`.

Effect on current cases: Struts, Shellshock and PyYAML can be blocked
(stop the shell / file read). zlib and the Go zip DoS cannot be prevented
cleanly — killing the process gives the same downtime.

---

## 6. eBPF ideas considered

| # | Idea | Picked |
|---|---|---|
| 1 | Runtime reachability: does the vulnerable function/library actually run? | **Yes** |
| 2 | Learned behaviour profiles enforced via BPF LSM (covers no-exploit CVEs) | **Yes** |
| 3 | Block exec of files not in the image (overlay upper layer) | Later (cheap win) |
| 4 | Attack recorder → auto-generated test cases | **Yes** |
| 5 | Decoy secrets / honeytokens | **Yes** (Batch 5) |
| 6 | Quarantine instead of kill | **Yes** (Batch 5: kernel lock-down + cgroup freeze, not SIGSTOP) |
| 7 | Kernel-event oracle for Phase B | Included in Phase 3 |
| 8 | TLS plaintext via OpenSSL uprobes | Limited (Go/Java differ) |
| 9 | XDP/TC exploit-signature drop | Limited (plaintext only) |
| 10 | Node shields against container-escape CVEs | Later |

---

## 7. Implementation plan

### Architecture
```
┌──────────── Central hub (one per company) ────────────┐
│ API · Postgres (inventory, policies) · ClickHouse     │
│ (events) · Dashboard (React) · test-case generator    │
└──────────────────────▲────────────────────────────────┘
                       │ gRPC + mTLS (inventory/events up, policies down)
┌──────────────────────┴──── each cluster ──────────────┐
│ Trivy Operator ──► Shield operator ◄──► Node agent    │
│  (VulnerabilityReports)  CRDs:          (DaemonSet)   │
│                          ShieldPolicy,       │        │
│                          BehaviorProfile,    ▼        │
│                          ReachabilityReport, Linux    │
│                          AttackRecord        kernel   │
└───────────────────────────────────────────────────────┘
```

| Part | Choice | Why |
|---|---|---|
| Node agent | Go + `cilium/ebpf` (open question: Rust + Aya) | Standard Go eBPF lib; K8s tooling is Go |
| eBPF programs | C with CO-RE (BTF) | One build across kernels |
| Operator | Kubebuilder | Standard |
| CVE source | Trivy Operator | Already scans images |
| Events | ClickHouse | Cheap at high volume |
| Inventory/policies | Postgres | Relational + audit |
| Dashboard | React | Multi-cluster via hub API |
| Signing | Cosign (images + eBPF objects) | Fixes PoC's unsigned guard |

### Node agent eBPF programs
Capabilities: `CAP_BPF` + `CAP_PERFMON` (+ `CAP_SYS_ADMIN` before 5.8). No ptrace.

**A. Pod mapping** — cgroup ID → container (containerd CRI) → pod, namespace, labels, owner (K8s informer).

**B. Reachability**
| Signal | Hook | Languages |
|---|---|---|
| Library loaded | LSM `file_mmap` / `file_open` on `.so`/`.jar` | All |
| Function called | uprobe + per-CPU counters | C, C++, Rust, Go (needs symbols) |
| Java/Python method | not practical (USDT needs `-XX:+ExtendedDTraceProbes`) | fall back to "loaded" |

Symbols: Go vuln DB (`vuln.go.dev`) lists affected functions; C libs from fix patches (top 100 by hand first). Output: `ReachabilityReport` per workload — `not-loaded` / `loaded` / `executed` + count + last seen.

**C. Behaviour lockdown**
- Learn: `sched_process_exec`, LSM `socket_connect`, LSM `file_open` (writes) → ring buffer → `BehaviorProfile` per Deployment.
- Enforce: same LSM hooks read the approved profile from BPF maps keyed by cgroup ID; return `-EPERM`.
- Modes: `learn` → `watch` → `block`; admin approval required for `block`.
- Fallback without BPF LSM: kprobe + `bpf_send_signal(SIGKILL)`.

**D. Attack recorder**
- Per-pod ring of last 256 events + first 4 KB of recent inbound requests (kprobe `tcp_recvmsg`).
- On DENY → `AttackRecord` → hub generates draft `tests/cases/<id>/` (`attack/exploit.sh` + oracle) → human review.
- Redaction on by default; capture opt-in per namespace. TLS captured as ciphertext unless OpenSSL/Go/Java hooks are added.

### Dashboard
| Screen | Shows |
|---|---|
| Fleet overview | clusters, nodes, pods, % guarded, CVEs executed/loaded/not-loaded, DENY 24h |
| Cluster | node agent health: kernel, BPF LSM on/off, overhead; namespaces |
| Workloads | images, pods, CVEs + reachability, shield mode, profile status |
| Pod detail | live events, blocks, applied policy |
| CVE explorer | one CVE fleet-wide: installed, running, guarded, Phase B passed |
| Risk queue | executed + unguarded CVEs ranked by severity and exposure |
| Policies | review/diff/approve profiles; watch/block; kill switch |
| Attacks | block timeline, evidence, "turn into test case" |
| Proof | catalog status: verified / impact-contained / unverified |
| Audit | who changed what, when |

Roles: viewer, app team (own namespaces), security admin. SSO login.

### Phases (estimates, 2–3 engineers; phases 0–3 ≈ 16–23 weeks)
| Phase | Scope | Exit gate |
|---|---|---|
| 0 Groundwork (2–3 wk) | agent skeleton, pod mapping, Helm chart, dev cluster with BPF LSM | live events on kind tagged with pod names |
| 1 Reachability (4–6 wk) | library + function tracking, Trivy link, hub, read-only dashboard | dashboard shows which CVEs actually run |
| 2 Behaviour lockdown (6–8 wk) | learn/watch, approval screen, block, canary, kill switch | Struts, Shellshock, PyYAML blocked; normal traffic passes |
| 3 Recorder + Phase B (4–6 wk) | AttackRecord, generator, `verify_guard.sh` with kernel-event oracle | a blocked attack becomes a passing Phase A/B case |
| 4 Enterprise readiness (ongoing) | multi-cluster, SSO/roles, signed eBPF objects, benchmarks, arm64 | running in one real pilot cluster |

### Risks
| Risk | Mitigation |
|---|---|
| BPF LSM off (needs kernel ≥ 5.7 + `bpf` in `lsm=`) | check EKS AL2023 / GKE COS / AKS in Phase 0; kprobe fallback |
| macOS dev (Docker Desktop kernel) | Lima/Multipass Linux VM booted with `lsm=...,bpf`, kind inside |
| False positives in block | ≥ 7 days learning, approval, canary, kill switch |
| uprobe overhead on hot paths | benchmark; budget < 2% CPU per node |
| Autopilot / Fargate refuse privileged pods | state in support matrix |
| Privileged agent as target | Cosign, mTLS, least-privilege RBAC |
| Captured data privacy | redaction default, opt-in, retention limit |
| Overlap with Tetragon / KubeArmor | lead with per-CVE reachability + Phase A/B proof |

### Repo layout
```
shield/
  agent/        Go node agent + bpf/*.c
  operator/     Kubebuilder CRDs + controllers
  hub/          API, storage, test-case generator
  dashboard/    React app
  deploy/helm/  Helm charts
  poc/          existing PoC + tests (Phase A/B harness)
```

### Next steps
- [x] Linux VM with BPF LSM + kind cluster inside (2026-12-01) — Colima VM (Ubuntu kernel 6.8): added `/etc/default/grub.d/90-bpf-lsm.cfg` with `lsm=lockdown,capability,landlock,yama,apparmor,bpf`, ran `update-grub`, restarted Colima; `/sys/kernel/security/lsm` now ends in `bpf`. kind cluster `shield-test` runs inside it.
- [ ] Check BPF LSM on EKS AL2023, GKE COS, AKS node images
- [x] Agent skeleton: `tp_btf/sched_process_exec` program, cgroup → pod mapping, JSON events (2026-12-01). Exit gate passed on kind: `agent/scripts/verify-phase0.sh` saw `/bin/uname` from `shield-verify/exec-probe`, tagged with pod and container. Runs with `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_RESOURCE` only (no privileged, no ptrace). Pod mapping reads the cgroup directory names in the kernel at exec time (no scan race); the cgroup-tree scan is only a fallback. Passed 4 runs in a row on a long-running agent.
- [x] Install Trivy Operator on the dev cluster; read VulnerabilityReports (2026-12-02, `make trivy`, demo namespaces only)
- [x] Phase 1 slice (2026-12-02): agent `fentry/security_mmap_file` + `fentry/security_file_open` (.jar) load tracking; hub joins agent observations with Trivy reports, classifies executed / loaded / not-loaded / unknown, writes `ReachabilityReport` CRDs (`kubectl get reach -A`), serves read-only dashboard (`make dashboard`). Exit gate `agent/scripts/verify-phase1.sh` passes. Results: Shellshock 254 findings → 9 executed, 41 loaded; Struts 780 findings → 176 loaded, CVE-2017-5638 loaded (`struts2-core-2.3.12.jar opened`).
- [x] Phase 1 function-level reachability (2026-12-06): `agent/bpf/funcs.bpf.c` + `internal/funcprobe`. Targets come from the agent chart's `functionTargets` (cve, package, severity, image substring, file path in the container, symbols) via a ConfigMap. The agent finds each running container's root filesystem under containerd's task dir (hostPath, read-only, `mountPropagation: HostToContainer`) and attaches one uprobe per file inode (shared image layers → one attachment covers all replicas); the attach cookie identifies the CVE/function; first call per cgroup is reported as observation kind `func`. Hub: a traced call marks the scanner finding `executed`; calls for CVEs the scanner did not report become extra findings flagged `traced` ("function-traced" on the dashboard).
  - Attach method: **uprobe_multi BPF links** (Linux 6.6+). The classic perf-event uprobe failed with `permission denied` because Ubuntu kernels set `kernel.perf_event_paranoid=4`, which blocks `perf_event_open` even with CAP_PERFMON. uprobe_multi does not use perf_event_open, so the agent still needs no SYS_ADMIN. Older kernels fall back to perf uprobes (which then need paranoid ≤ 2).
  - Exit gate `agent/scripts/verify-phase1-funcs.sh` (in `make verify`): zlib 1.2.11 statically linked into `/app/zvuln.so` (invisible to Trivy, no shared library loaded). One normal request → hub shows CVE-2022-37434 `executed`, evidence "vulnerable function /app/zvuln.so:inflateGetHeader called"; exploit → container dies with exit code 139 (SIGSEGV). Passed 3/3 on repeated runs.
  - Demo app fix: `allow_reuse_address` so it can rebind port 8080 right after a crash (it crash-looped with `Address already in use`).
- [ ] Phase 1 remaining: Python/Node packages without module observations stay `unknown`
- [x] Phase 2 slice (2026-12-03): BPF LSM `bprm_check_security` exec allowlist per workload (`BehaviorProfile` CRD, `kubectl get bp -A`); hub learns profiles from observed execs, modes learn → watch → block / off, canary flag, kill switch; dashboard Policies + Attacks screens; agent needs `MAC_ADMIN` (still not privileged). Exit gate `agent/scripts/verify-phase2.sh`: Struts (`/bin/bash` by java), Shellshock (`/bin/cat` by the CGI script) and PyYAML (`/usr/bin/id` by python) all blocked in the kernel, normal traffic works — 3/3 PASS.
- [x] Phase 2 completed (2026-12-04): added `lsm/socket_connect` (ip:port allowlist, loopback allowed) and `lsm.s/file_open` (write-directory allowlist, /dev /proc /sys allowed) rules; new-executable rule (program file changed after pod start is refused, by inode ctime); pod-cgroup fallback + immediate sync on pod events (closes the 3s gap); Kubernetes Events `ShieldDenied` / `ShieldWouldDeny`; profile exclusions and `--min-learning`; agent and hub memory pruning. `verify-phase2.sh` 3/3 and `verify-phase2-rules.sh` 4/4 PASS (in-process connect to 1.1.1.1:80 and write to /tmp/pwned refused with EPERM).
- [x] ARM64 images (2026-12-05): Dockerfiles cross-compile on the build machine's CPU (`--platform=$BUILDPLATFORM`, `GOARCH=$TARGETARCH`; eBPF bytecode is CPU-independent); `make images-arm64` builds and loads them, `make images-multiarch REGISTRY=...` pushes amd64+arm64. Verified: `shield-agent` binary is `ELF 64-bit ARM aarch64`. Not yet run on ARM hardware.
- [x] Python/Node module tracking (`module` observations from site-packages / node_modules); hub classifies pypi/npm findings
- [x] CVE-2022-37434 case files completed; image `shield-local/cve-2022-37434:1` built, demo namespace `demo-zlib` (added to `make demo` and the Trivy targets)
- [x] Phase 3 attack recorder (2026-12-07), exit gate `agent/scripts/verify-phase3.sh` 5/5:
  - Kernel: `agent/bpf/capture.bpf.c`, `fexit/ksys_read` + `fexit/__sys_recvfrom` (BPF links, no perf_event_open); only cgroups whose profile has `spec.capture: true`, only socket fds, first 4095 bytes per read (an `asm` mask keeps the verifier's bound; clang drops a plain `&=`).
  - Agent `internal/recorder`: per pod the last 256 events (exec, lib, jar, module, write, connect, func, violation) and 8 inbound requests (reads joined per pid/fd within 2 s, 16 KB each; kubelet `kube-probe` requests skipped). Redacted on the node: Authorization / Cookie / Set-Cookie / X-Api-Key headers, `token`/`password`/`secret`/`api_key`/… query and form values, JSON fields of the same names. The first violation of a pod per minute carries the record.
  - Hub: `AttackRecord` CRD (`kubectl get attack -A`), trigger = last HTTP request before the violation, 7-day retention; `GET /api/v1/attacks[/{ns}/{name}[/testcase]]`; `POST /api/v1/profiles/{ns}/{name}/capture`. The test case zip follows `poc/tests/cases/<id>` (case.env with `EXPECT_VIOLATION_KIND/PATH`, `attack/replay.py` replays the raw request and fixes Content-Length after redaction, benign + exploit scripts, k8s manifests, README with the event timeline). Dashboard: capture toggle (Policies), Recorded attacks table with View / Download test case (Attacks).
  - Gate: PyYAML exploit recorded (trigger `POST /parse`, violation `denied exec /usr/bin/id by python`), secrets in the preceding request redacted, test case downloaded and passed `verify_guard.sh` on its own (fresh namespace, learn, block, replay → denied).
- [x] Phase B harness (2026-12-07): `poc/tests/harness/verify_guard.sh` replaces the Frida stub: own namespace, learn with benign traffic, block, benign must pass, exploit must produce a kernel `denied` violation and lose its harmful output. `run_all.sh guard` / `make guard-all`: Struts, Shellshock, PyYAML **PASS** (kernel denied `/bin/bash` by java, `/bin/cat` by the CGI, `/bin/id` by python); memory-crash and CVE-2022-37434 **NOT COVERED** (memory corruption), and they restart cleanly in block.
- [x] Restart-under-block bugs found by the harness and fixed (2026-12-07):
  - Startup execs were never learned (the profile is created after the pod starts), so a restarted container was refused its entrypoint. Hub now always learns observations from the first 2 minutes of each running pod.
  - runc writes `exec.fifo` under `/run/containerd/runc/k8s.io/<id>/` on every container start (any containerd cluster), and kind's hook writes into `.../<id>/rootfs/`. The write rule now skips `/run/containerd/` (runtime state, invisible inside a running container); the agent reports rootfs host paths as container paths (`/x`). Residual: a container that creates its own `/run/containerd/` directory can write there unchecked; executing anything from it is still caught by the new-executable rule.
  - Block mode refuses a crashing process's core dump write (`/app/core.1`); intended.
- [x] Phase 4 (2026-12-07):
  - Postgres (`internal/store/pg.go`, pgx): write-through of every agent batch, restore at start, prune; bundled single Postgres in the hub chart (`postgres.enabled`, generated password kept across upgrades) or `externalURLSecret`. Gate `verify-phase4-store.sh`: 3 s after a hub restart all 165 observations and 5 violations were back (agents resend only every ~2.5 min).
  - Hub runs without Trivy Operator (no VulnerabilityReport CRD → no CVE findings, everything else works; it used to hang at start).
  - Agent token: generated `shield-agent-token` secret; the hub refuses agent posts without it (401).
  - SSO (`internal/auth`): OIDC code flow (go-oidc), split-horizon issuer (`internalURL`), HMAC-signed session cookies (8 h), roles viewer / app (its namespaces) / admin from `email:` / `group:` subjects, `/api/v1/me`, dashboard redirects to sign-in. Demo Dex (`values-sso-demo.yaml`). Gate `verify-phase4-sso.sh` 12/12 with real Dex logins (incl. forged and rewritten cookies → 401). Note: `helm upgrade` without values reuses the previous ones; the gate turns SSO off explicitly.
  - Multi-cluster (`internal/central`): cluster hubs push snapshots every 30 s over mTLS; the central hub requires a client certificate from the shared CA whose CN equals the cluster name (403 otherwise); latest snapshot per cluster in memory and Postgres; Clusters tab. `deploy/scripts/mtls-certs.sh`, `deploy/scripts/multicluster-demo.sh` (kind `shield-test` central + kind `shield-member` member on the shared `kind` Docker network, NodePort 30443; minikube dropped 2026-12-07). Gate `verify-phase4-multicluster.sh` 5/5.
  - Image signing: `deploy/scripts/sign-images.sh` (local registry `shield-registry`, cosign v2.4.1 in a container, key in `.secrets/cosign/`, no public transparency log). 5/5 incl. unsigned and swapped-tag images rejected. Admission enforcement is a Kyverno policy template (`deploy/policies/kyverno-verify-shield-images.yaml`); Kyverno is not installed on the local cluster.
  - Metrics: `/metrics` on the hub (findings by status/severity, guarded, agents, profiles by mode, batches, violations, attack records) and on agents `:9090` (events by kind, violations, hub sends, uprobes attached, captured bytes, features, process CPU/RSS); scrape annotations in both charts. No client library (`internal/metrics`).
  - Overhead (`agent/scripts/bench-overhead.sh`, `make bench`): syscall-heavy micro-benchmark in one pod, median of 9, single-node VM so noisy: total +9.7% in learn, +1.9% in block vs. agent removed; agent 6.9% of one core during the run; 0 violations in block. Not yet measured on real nodes or with realistic traffic.
  - Pilot runbook: `docs/pilot-runbook.md` (go/no-go checks, install, week-by-week rollout, access, rollback, exit criteria, known limits).
- [x] Batch 5: decoys and quarantine (2026-12-07), gate `agent/scripts/verify-phase5.sh` (`make verify-phase5`) 12/12:
  - Decoy files: `BehaviorProfile.spec.decoys` (absolute file paths, at most 32) and `spec.autoQuarantine`. `lsm.s/file_open` reports any open of a decoy (read or write) as `decoy-opened`, in learn, watch and block; it is never refused, so the intruder gets the fake content. Profiles with decoys are loaded into the kernel in learn mode too; their pods pay a `bpf_d_path` + hash on every file open. Kubernetes Event `ShieldDecoyOpened` (Warning). Dashboard: decoy list and "quarantine on open" per profile (Policies). The decoy file itself is planted by the workload owner (e.g. a fake-credentials Secret mounted with `subPath`; a plain Secret volume shows up under `..data/` and would not match).
  - Quarantine (`hub/internal/quarantine`): `POST /api/v1/pods/{ns}/{pod}/quarantine {freeze, reason}`, `.../release`, `GET /api/v1/quarantined`; admin, or the app role in its namespaces. The hub strips the pod's labels (kept in `shield.local/original-labels`) and sets `shield.local/quarantine=true`: the ReplicaSet releases the pod and starts a replacement, Services drop it. The agent gives the pod's cgroups kernel profile ID 0 in block mode (no allowlist has ID 0): every exec, non-loopback connect and write outside /dev, /proc, /sys is refused, reported with mode `quarantine`. `freeze: true` also writes `cgroup.freeze` for the pod cgroup (agent flag `--allow-freeze`, chart `quarantine.freeze`, which mounts the cgroup tree read-write). Release lifts both; labels stay stripped, so the pod does not rejoin its workload and stays until deleted.
  - Gate: fake AWS credentials opened through the PyYAML exploit in learn mode → violation + Event, a normal file → nothing; quarantine → orphaned + replacement running, `kubectl exec` refused, in-process connect to 10.96.0.1:443 refused; freeze → pod stops answering; release → answers and accepts exec again; autoQuarantine → the replacement pod quarantined on its first decoy open.
  - Limits: `kubectl exec` / ephemeral debug containers are refused in a quarantined pod too (investigate from the node, or release first); exec liveness probes fail and the kubelet restarts the container (HTTP probes keep working unless frozen); a StatefulSet cannot create a replacement with the same pod name while the quarantined pod exists.
- [x] Remediation tracking + ACME Shop end-to-end demo (2026-12-08):
  - Hub `internal/remediation`: one issue per workload / container / CVE for reachable CRITICAL+HIGH findings (`--remediation-min-severity`) and every function-traced one; states reachable → guarded → fixed (CVE gone after the image changed, confirmed by the new image's scan, or for traced CVEs by the function no longer being called) / gone; reopened if it returns. Per-workload timeline: detected, guarded, attacks refused/logged (repeats folded), decoy opened, quarantined/released (with who), profile changes, image rollouts, container restarts, fixed. Persisted in Postgres (`documents` table). `GET /api/v1/remediation[?namespace=]`, dashboard **Remediation** tab.
  - `demo/acme-shop`: storefront gateway + catalog (Struts CVE-2017-5638) + orders (PyYAML CVE-2017-18342, Postgres, decoy AWS key) + invoices (Shellshock) + media (static zlib CVE-2022-37434) + loadgen; v2 images for orders/invoices/media. `run.sh` stages deploy → learn → protect → attack → remediate → verify; `make acme-shop`.
  - Bugs found by the demo and fixed:
    - **Function tracing wedged crashed containers.** A uprobe_multi link holds a path in the container's root filesystem; containerd could not unmount it ("device or resource busy") and never reported the exit, and the agent only detached when the pod status said the container stopped. The agent now asks the kernel (container cgroup `cgroup.events` populated 0, or cgroup gone) every 2 s. A crashed container now restarts in ~20 s.
    - **A container's first events had no container name** (the kubelet reports which ID is which name a moment later), so startup loads (e.g. bash mapped by the Shellshock CGI) never reached the scanner join. The agent holds unnamed observations up to 30 s and renames them once the pod status names the container.
    - **Trivy could not scan images loaded with `kind load`** (image mode pulls from a registry). Trivy now runs with `trivy.command=rootfs` (scan job runs inside the workload's own image); `filesystem` mode was tried first and misses installed Python packages.
    - Traced findings were labelled with the newest image during a rollout; they now carry the calling pod's image, and only calls from running pods count.
    - Quarantined pods kept their workload (annotation `shield.local/original-owner`) instead of showing up as bare pods.
    - `verify-phase3.sh` waits out the recorder's one-record-per-pod-per-minute window after Phase 2's identical exploit.
- [ ] Pick the first 10 CVEs for reachability (start with the Phase A cases)
- [ ] Clickable dashboard mock-up: Fleet overview, Workloads, Risk queue

### Open questions
- Agent language: Go + `cilium/ebpf` or Rust + Aya?

- [x] Build machine (2026-12-06): Colima raised to 6 CPUs / 8 GB / 50 GB disk (was 2 / 4 / 30; the build failed with "no space left on device"). Full agent+hub image build and deploy: ~7.7 min uncached, ~40 s cached.
