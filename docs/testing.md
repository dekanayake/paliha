# Testing Paliha

Where you can run Paliha, how to reach it safely, and what to test. For an
AI agent (Claude Code and others), the same steps are in [SKILL.md](../SKILL.md).

## 1. Pick a cluster

| Option | Enforcement (watch/block) | Effort | Status |
|---|---|---|---|
| **Your own cluster** (k3s, kubeadm, RKE2, ...) on Linux nodes with the BPF LSM | yes | install with Helm | supported |
| **GCP test cluster**: [deploy/terraform/gcp](../deploy/terraform/gcp/README.md), 2 VMs with k3s | yes | `make gcp-up` | supported |
| **Managed node pools** (GKE, EKS, AKS) | no (no BPF LSM); reachability, learning, attack recorder still work | install with Helm | supported, observe-only |
| **kind** on a Linux host (or a Linux VM such as colima) with the BPF LSM | yes | `kind create cluster` | developer targets exist (`make deploy verify`); user guide **planned** |
| Docker Desktop / kind on macOS without a Linux VM that has the BPF LSM | no | | not supported |

Node requirements: Linux kernel ≥ 5.8 with BTF (`/sys/kernel/btf/vmlinux`),
`bpf` in `/sys/kernel/security/lsm` for enforcement, cgroup v2, containerd.
Kernel ≥ 6.6 is recommended (function tracing via uprobe_multi).

## 2. Reach the cluster without exposing it

The demo workloads are **deliberately vulnerable**. Rules for any test cluster:

- Never expose demo services: no `LoadBalancer`, `NodePort` or Ingress for
  them. `make boutique` removes Online Boutique's public load balancer.
- Use `kubectl port-forward` for everything you open in a browser: it goes
  through the Kubernetes API connection you already have.

  ```sh
  kubectl -n shield-system port-forward svc/shield-hub 8080:8080   # dashboard
  kubectl -n boutique port-forward svc/frontend 8081:80             # Online Boutique
  ```

- Keep the Kubernetes API and SSH off the open internet. Best: no inbound
  rules at all, reached through a cloud tunnel (AWS EC2 Instance Connect
  Endpoint, GCP Identity-Aware Proxy, a VPN or a bastion). The GCP Terraform
  here opens SSH and the API to **your IP only** (`admin_cidr`, never
  `0.0.0.0/0`).
- No cloud credentials on the nodes (no instance role or VM service account),
  and block pods from the cloud metadata service: a successful exploit must
  not find a cloud token.

## 3. Install

Any cluster, with the images CI publishes (`ghcr.io/dekanayake/shield-agent`,
`shield-hub`; tags `main` and `sha-<commit>`):

```sh
deploy/scripts/deploy.sh --target context --context <your-context> --images ghcr
#   add --k3s on k3s or RKE2 nodes (containerd under /run/k3s)
```

Or with Helm directly: see [SKILL.md](../SKILL.md#install). Build from source
instead with `--images local` (needs Docker and a way to copy images onto the
nodes: `--load-images CMD`) or `make images-multiarch REGISTRY=<your registry>`.

## 4. What to test

| Test | How | Expected |
|---|---|---|
| Install health | `kubectl -n shield-system get pods` | hub, Postgres and one agent per node Running |
| Agent on your kernel | `kubectl -n shield-system logs ds/shield-agent` | no errors; `enforcement disabled` means the node has no BPF LSM (observe-only) |
| Learning | deploy any workload, wait, `kubectl get bp -A` | a BehaviorProfile per workload, programs and connections growing |
| Reachability | install Trivy Operator (`make trivy`), `kubectl get reach -A` | CVEs marked executed / loaded / not loaded |
| Blocking | `make acme-shop` (kind) or `make gcp-acme-shop` | attacks refused (`EPERM`), decoy opened, quarantine, remediation |
| False positives | Online Boutique (`make boutique` / `make gcp-boutique`), learn, then watch/block | its 11 services keep working; no violations from normal traffic |
| AI triage | `ANTHROPIC_API_KEY` set at deploy, then `demo/acme-shop/triage-check.sh` after the attack stage | catalog and invoices high/critical, orders critical, verdict `attack` |
| Overhead | `make bench` | CPU/latency with the agent off, learning, blocking |

Switch a profile's mode from the dashboard (Policies) or:

```sh
kubectl -n <ns> patch bp <name> --type merge -p '{"spec":{"mode":"watch"}}'   # learn | watch | block
```

Use `watch` before `block` on anything you care about: block refuses every
program, connection and write the profile did not learn.

## 5. Report results

Open an issue with: kernel (`uname -r`), distribution, Kubernetes flavour and
version, the content of `/sys/kernel/security/lsm`, agent logs, and what
worked or broke. Do not paste API keys, kubeconfigs or captured traffic from
real systems.
