# Pilot runbook: eBPF runtime shield on a real cluster

For a first production-like pilot: one non-critical cluster, a few teams'
workloads, about four weeks. Everything here has been exercised on the local
kind cluster (`make verify`, Phases 0–4); the pilot is the first run on real
nodes, real traffic and real kernels.

## 0. Go / no-go checklist

| Check | How | Must be |
|---|---|---|
| Kernel ≥ 5.8 with BTF | `ls /sys/kernel/btf/vmlinux` on a node | present |
| BPF LSM active (for enforcement) | `cat /sys/kernel/security/lsm` | ends in `,bpf` |
| uprobe_multi (function tracing without `perf_event_open`) | kernel ≥ 6.6 | otherwise function tracing needs `kernel.perf_event_paranoid` ≤ 2 |
| cgroup v2 | `stat -fc %T /sys/fs/cgroup` | `cgroup2fs` |
| containerd runtime | `kubectl get nodes -o wide` | `containerd://` (function tracing reads `/run/containerd/io.containerd.runtime.v2.task`) |
| Pod security allows the agent | the agent needs CAP_BPF, CAP_PERFMON, CAP_SYS_RESOURCE, CAP_MAC_ADMIN, hostPath `/sys/fs/cgroup` and the containerd task dir (read-only) | an exemption for `shield-system` |
| No other BPF LSM product | Tetragon, Falco (modern eBPF probe) and KubeArmor can coexist for observation; only one product should enforce | agreed owner |

Managed node pools usually lack the BPF LSM. Without it the agent runs with
`enforce` off: reachability, function tracing, learning and the attack
recorder all still work; only watch/block do not.

## 1. Install

```bash
# images: build, push and sign (deploy/scripts/sign-images.sh shows the flow)
make images-multiarch REGISTRY=registry.example.com/shield TAG=pilot-1

kubectl apply --server-side -f deploy/helm/shield-hub/crds/
helm upgrade --install shield-hub deploy/helm/shield-hub -n shield-system --create-namespace \
  --set image.repository=registry.example.com/shield/shield-hub --set image.tag=pilot-1 \
  --set clusterName=pilot-eu-1 \
  --set minLearning=168h \
  --set postgres.externalURLSecret=shield-hub-db \
  -f sso-values.yaml                       # see section 4
helm upgrade --install shield-agent deploy/helm/shield-agent -n shield-system \
  --set image.repository=registry.example.com/shield/shield-agent --set image.tag=pilot-1
```

- `minLearning=168h`: no profile can leave learn mode for 7 days unless forced.
  Whatever this is set to, the Policies tab (and `learningWarning` in
  `/api/v1/profiles`) warns about every profile that learned for less than 7
  days. An attack during learning is learned too: check the lists before block.
- Trivy Operator must be installed for CVE findings (`make trivy` shows the
  settings used locally; scope it with `targetNamespaces`).
- Postgres: use a managed database (`shield-hub-db` secret with key `url`).
  The bundled single Postgres pod is fine for a test, not for a pilot.

Check: `kubectl -n shield-system logs ds/shield-agent | grep started` shows
`features` with `exec`, `loads`, and (where available) `enforce`,
`functions`, `capture`. Prometheus scrapes `:9090/metrics` on agents and
`:8080/metrics` on the hub (pod annotations).

## 2. Week 1: observe only

- Every workload gets a `BehaviorProfile` in **learn** mode automatically.
- Review the dashboard daily: Risk queue (reachable CVEs first), Workloads,
  Policies (what each workload runs, connects to and writes).
- Agent overhead (alert thresholds):
  - `rate(process_cpu_seconds_total{app="shield-agent"}[5m])` < 0.05 core per node
  - `process_resident_memory_bytes` < 200 MiB
  - `shield_agent_hub_sends_total{result="error"}` flat
- Run `agent/scripts/bench-overhead.sh` once on a pilot node (test namespace
  only; it removes the agent from the node for a minute).

## 3. Weeks 2–3: watch, then block, one workload at a time

1. Pick a workload whose profile looks complete (Policies tab; no drift for
   a few days). Exclude anything wrong with ×.
2. **watch** for 2–3 days. Every would-deny appears in the Attacks tab and as
   a Kubernetes Event (`ShieldWouldDeny`) on the pod. Expected: none. Each
   one is either a missing profile entry (exclude or let it relearn) or real.
3. **block** with **canary** on: only the first pod enforces.
4. After a day without denials, canary off.
5. Restart the workload once while in block (`kubectl rollout restart`): the
   pods must come back. Startup behaviour (entrypoint, runtime hooks) is
   learned from each pod's first 2 minutes; this check proves it.

Turn **capture** on for blocked workloads that face the internet: violations
then carry the last requests (secrets redacted on the node) as
`AttackRecord`s, which download as test cases.

Decoys: give internet-facing workloads one or two decoy files (fake cloud
credentials mounted from a Secret with `subPath`, listed in the profile's
**Decoys** on the Policies tab). Any open is a `decoy-opened` alert, in every
mode. Turn on **quarantine on open** once a decoy has stayed silent for a week.

## 3b. Responding: quarantine

Attacks tab → a violation → **Quarantine** (or `POST
/api/v1/pods/{ns}/{pod}/quarantine`). The pod leaves its workload and
Services (a replacement starts) and the kernel refuses everything it tries to
run, connect to or write; **Freeze** also stops its processes. Investigate
from the node (`kubectl exec` is refused too), then delete the pod. **Release**
lifts the lock-down without returning the pod to its workload.

## 4. Access

```yaml
# sso-values.yaml
sso:
  enabled: true
  issuer: https://login.example.com          # your IdP
  clientID: shield-hub
  clientSecret: <from the IdP>
  redirectURL: https://shield.example.com/auth/callback
  roles:
    admins: ["group:security-engineering"]
    appTeams:
      - {subjects: ["group:payments-dev"], namespaces: [payments]}
    defaultRole: viewer
```

- Expose the hub with TLS (Ingress). Sessions are HMAC-signed cookies, 8 h.
- `viewer` reads; `app` changes profiles and quarantines pods only in its
  namespaces; `admin` everything, including the kill switch.
- Agents authenticate with the generated `shield-agent-token` secret.
- `/metrics` and `/healthz` are not behind sign-in; restrict them with a
  NetworkPolicy to Prometheus and the kubelet.

## 5. Rollback

| Situation | Action | Effect |
|---|---|---|
| A workload is being refused something it needs | Policies → that workload → **watch** (or exclude the item) | within 3 s; nothing is refused |
| Many workloads affected | **Kill switch** (admin) | every blocking profile → watch, within 3 s |
| A pod was quarantined by mistake | Attacks → Quarantined pods → **Release**, then delete the pod (its replacement already runs) | lock-down and freeze lifted within 3 s |
| Agent misbehaving on a node | `kubectl -n shield-system delete pod <agent>`; or remove the DaemonSet | programs detach when the agent exits; nothing is enforced without it |
| Remove everything | `helm uninstall shield-agent shield-hub -n shield-system`; delete the CRDs | profiles and reports deleted with the CRDs |

Enforcement fails open: if the agent stops, the kernel programs go with it.

## 6. Exit criteria for the pilot

- No unplanned denial of legitimate behaviour in block mode for 2 weeks.
- Agent CPU and memory within the thresholds above on every pilot node.
- Each critical/high CVE in pilot workloads classified (executed / loaded /
  not loaded); the not-loaded share is the triage saving.
- At least one real or red-team attack path refused by the kernel and
  visible as a violation (and AttackRecord, where capture was on).

## Program names and files

A profile learns each program's name and the file it leads to (`spec.execFile`,
e.g. `/bin/date -> /usr/bin/date`). In block mode a name may start only its
learned files.

- **Upgrading Paliha:** apply the CRDs first (`kubectl apply --server-side -f
  deploy/helm/shield-hub/crds/`; Helm does not). Profiles learned before this
  rule keep working but check names only. To get the stricter check, set the
  profile to `learn`, restart its pods, let it learn, then block again.
- **Upgrading an app image:** a versioned file name can change
  (`python3 -> python3.11` to `python3.12`) and would be refused. Set the
  profile to `learn` or `watch` for the rollout, then block again.

## Known limits

- Memory-corruption crashes (e.g. CVE-2022-37434) are not prevented; block
  mode stops what an attacker runs, connects to or writes after a takeover.
- Function tracing needs the vulnerable function's symbol in the file (not
  stripped) and containerd.
- The write rule skips `/dev/`, `/proc/`, `/sys/` and the container
  runtime's task directory (setup writes before a container starts).
- In-memory analysis per hub; one hub replica per cluster.
- Quarantine: exec liveness probes fail (the kubelet restarts the container);
  a StatefulSet gets no replacement while the quarantined pod exists.
- `quarantine.freeze: true` (default) mounts the node's cgroup tree
  read-write into the agent; set it false if that is not acceptable.
