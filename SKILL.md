---
name: paliha
description: Install, test, operate and uninstall Paliha, an eBPF runtime shield for Kubernetes (learned behaviour profiles enforced with the BPF LSM, runtime CVE reachability, attack recorder, optional AI triage). Use when asked to install or deploy Paliha on any cluster, check whether nodes support it, run its demos or tests, turn on the AI reviewer/triage, switch profiles between learn/watch/block, review whether a profile is safe and complete, troubleshoot it, or remove it.
---

# Paliha

Paliha runs one **agent** per node (a DaemonSet with eBPF programs) and one
**hub** (Deployment + Postgres) in namespace `shield-system`. Custom resources:
`BehaviorProfile` (`bp`), `ReachabilityReport` (`reach`), `AttackRecord`.
Repository: https://github.com/dekanayake/paliha. Testing guide for people:
`docs/testing.md`.

**More specific skill:** [skills/profile-review/SKILL.md](skills/profile-review/SKILL.md).
Read it before you review a profile, look for gaps in learning, handle a false
alarm, or help decide whether a workload is ready for `watch` or `block`.

## Rules (always)

- **Ask before installing on a cluster that runs anything real.** Say which
  cluster (`kubectl config current-context`) you are about to change.
- **Never switch a profile to `block` without the user's yes.** Block refuses
  every program, connection and file write the profile did not learn; it can
  break a workload. Suggest `watch` first, after a
  [profile review](skills/profile-review/SKILL.md).
- **Never put an API key on a command line** (it lands in shell history and
  process lists). Pipe it into a Secret through stdin, as below.
- **Never expose the demo workloads** (`demo/`, `poc/tests/cases/`): they are
  deliberately vulnerable. No LoadBalancer, NodePort or Ingress for them; use
  `kubectl port-forward`. Run them only on disposable clusters.
- Confirm before anything destructive: deleting CRDs deletes every learned
  profile; `terraform destroy` deletes the test cluster.

## 1. Check the nodes

Needed on every node: Linux kernel ≥ 5.8 with BTF, cgroup v2, containerd.
For enforcement (watch/block) the **BPF LSM** must be active. Without it
Paliha still learns, reports reachability and records attacks (observe-only).
Managed node pools (GKE, EKS, AKS) usually lack the BPF LSM.

With SSH to a node:

```sh
uname -r                              # >= 5.8; 6.6+ recommended
ls /sys/kernel/btf/vmlinux            # BTF present
cat /sys/kernel/security/lsm          # contains "bpf" -> enforcement possible
stat -fc %T /sys/fs/cgroup            # cgroup2fs
```

Without SSH (a debug pod with the node's filesystem at /host):

```sh
kubectl debug node/<node> --image=busybox:1.36 -- sh -c \
  'uname -r; ls /host/sys/kernel/btf/vmlinux; cat /host/sys/kernel/security/lsm'
kubectl logs <node-debugger-pod-name>      # printed by the command above
kubectl delete pod <node-debugger-pod-name>
```

To turn the BPF LSM on (Ubuntu/Debian, needs a reboot, ask first):

```sh
echo 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX lsm=lockdown,capability,landlock,yama,apparmor,bpf"' \
  | sudo tee /etc/default/grub.d/90-bpf-lsm.cfg && sudo update-grub && sudo reboot
```

Container runtime path (agent value `containerdTasks`):
- containerd (kubeadm, most clusters): `/run/containerd/io.containerd.runtime.v2.task` (default)
- k3s and RKE2: `/run/k3s/containerd/io.containerd.runtime.v2.task` (`-f deploy/helm/shield-agent/values-k3s.yaml`)

## 2. Install

Pick what fits the user; all need `kubectl` and `helm`, and a clone of the
repository (the charts are in `deploy/helm/`).

### A. Any cluster, published images (recommended)

CI publishes multi-arch images to `ghcr.io/dekanayake/shield-agent` and
`ghcr.io/dekanayake/shield-hub`, tags `main` (latest) and `sha-<commit>`.

```sh
deploy/scripts/deploy.sh --target context --context <ctx> --images ghcr [--tag sha-<commit>] [--k3s]
```

The same with Helm directly:

```sh
R=ghcr.io/dekanayake TAG=main
kubectl apply --server-side -f deploy/helm/shield-hub/crds/     # helm never upgrades CRDs
helm upgrade --install shield-hub deploy/helm/shield-hub -n shield-system --create-namespace \
  --set image.repository=$R/shield-hub --set image.tag=$TAG --set image.pullPolicy=Always
helm upgrade --install shield-agent deploy/helm/shield-agent -n shield-system \
  --set image.repository=$R/shield-agent --set image.tag=$TAG --set image.pullPolicy=Always
  # k3s / RKE2: add  -f deploy/helm/shield-agent/values-k3s.yaml
```

Useful hub values: `minLearning` (minimum learning time before watch/block;
`168h` for anything real, `0s` for demos), `postgres.externalURLSecret`,
`sso.*` (OIDC login and roles; without SSO the dashboard is open to anyone who
can reach the hub, so keep it behind port-forward).

### B. Build from source

```sh
make test                                         # unit tests, any OS
make images                                       # shield-agent:dev, shield-hub:dev (needs Docker)
make images-multiarch REGISTRY=<registry> TAG=<tag>   # amd64 + arm64, pushed
```

Then install as in A with your registry, or copy the `:dev` images onto the
nodes: `deploy/scripts/deploy.sh --target context --context <ctx> --images local --load-images "<command that imports images on every node>"`.

### C. A disposable GCP test cluster

`deploy/terraform/gcp` creates 2 VMs with k3s and the BPF LSM on
(about $111/month if left running; stop or destroy it between tests). Needs a
GCP project and `terraform.tfvars` with `project_id` and `admin_cidr` (the
user's IP as /32, never 0.0.0.0/0).

```sh
make gcp-up            # VMs, k3s, ~/.kube/shield-gcp.yaml
make gcp-deploy        # IMAGES=ghcr to use published images
make gcp-down          # delete everything (confirm first)
```

### D. kind

Planned as a supported path. Developer targets exist today (`make deploy
verify`, cluster `shield-test`) but need a Linux host or Linux VM whose kernel
has the BPF LSM; kind on macOS without such a VM cannot enforce.

## 3. AI reviewer and triage (optional)

Claude reviews a profile before enforcement and rates observed attacks
(criticality, next actions). Advice only: a person applies every action.

```sh
printf '%s' "$ANTHROPIC_API_KEY" | kubectl -n shield-system create secret generic shield-hub-anthropic \
  --from-file=apiKey=/dev/stdin --dry-run=client -o yaml | kubectl apply -f -
helm upgrade shield-hub deploy/helm/shield-hub -n shield-system --reuse-values \
  --set reviewer.enabled=true --set triage.auto=false
```

`deploy.sh` does this when `ANTHROPIC_API_KEY` is set in the shell. Each
review or triage is one Claude request. Observed IPs are redacted before
sending (`reviewer.redactIPs`, on by default).

## 4. Verify

```sh
kubectl -n shield-system get pods                      # hub, postgres, one agent per node: Running
kubectl -n shield-system logs ds/shield-agent | head   # "enforcement disabled" = no BPF LSM on that node
kubectl get bp -A                                      # profiles appear as workloads run (mode: learn)
kubectl -n shield-system port-forward svc/shield-hub 8080:8080   # dashboard: http://localhost:8080
```

Reachability needs Trivy Operator (`make trivy` shows the settings used).

## 5. Operate

```sh
kubectl get bp -A                                  # mode, programs learned
kubectl get attackrecords -A
# mode: learn | watch | block (needs the port-forward from section 4)
curl -sf -X POST -H 'Content-Type: application/json' -d '{"mode":"watch"}' \
  http://localhost:8080/api/v1/profiles/<ns>/<name>/mode
```

Change modes through the hub (this call or the dashboard), not with `kubectl
patch`: the hub checks the minimum learning time and records when learning
ended. The dashboard (Policies, Attacks, Remediation tabs) also has approvals,
canary and a kill switch. With SSO on, use the dashboard.

## 6. Demos (disposable clusters only)

- `demo/acme-shop/`: 6 services, 4 vulnerable (Struts, PyYAML, Shellshock,
  zlib): learn, protect, attack, remediate. `demo/acme-shop/build.sh`, then
  `demo/acme-shop/run.sh deploy|learn|protect|attack|remediate|verify`
  (`KUBE_CONTEXT`, `LOAD_IMAGES` select the cluster and image loader).
  `demo/acme-shop/triage-check.sh` checks the AI triage after `attack`.
- Online Boutique (11 services, normal behaviour; tests false positives):
  `make boutique` / `make gcp-boutique`.

## 7. Uninstall

```sh
helm uninstall shield-agent shield-hub -n shield-system
kubectl delete namespace shield-system
# deletes every profile, report and attack record; confirm with the user first:
kubectl delete -f deploy/helm/shield-hub/crds/
```

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Agent `CrashLoopBackOff`, BPF load errors | kernel < 5.8 or no BTF; check section 1 |
| `enforcement disabled` in agent logs | no BPF LSM on that node; observe-only, or turn it on (section 1) |
| No function-level reachability | wrong `containerdTasks` path (k3s/RKE2 need values-k3s.yaml) |
| `ImagePullBackOff` on ghcr images | tag does not exist yet, or the package is private |
| Profiles stay in `learn` | `minLearning` not reached, or approvals pending in the dashboard |
| AI panels say disabled | `shield-hub-anthropic` Secret missing, or `reviewer.enabled=false` |
