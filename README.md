# Paliha

**Paliha** (පලිහ, Sinhala for *shield*) is an eBPF runtime shield for
Kubernetes. It learns what each workload normally does, enforces that in the
kernel with the BPF LSM, and tells you which known vulnerabilities are
actually reachable at runtime.

> **Status: experimental.** Built and tested on local kind clusters; the first
> runs on real nodes are what we need help with. Not production-ready.

## What it does

| Feature | How |
|---|---|
| **Runtime reachability** | Joins Trivy Operator findings with what the agent sees load and execute (libraries, JARs, vulnerable functions via uprobes): each CVE is *executed*, *loaded*, *not loaded* or *unknown* (`ReachabilityReport` CRD). |
| **Behaviour profiles** | Learns the programs, connections and write directories of each workload (`BehaviorProfile` CRD), then `watch` (log) or `block` (BPF LSM refuses with `EPERM`). Canary, kill switch, minimum learning time, approvals. |
| **Attack recorder** | Captures the request that came right before a violation (redacted on the node) and turns it into a replayable test case (`AttackRecord` CRD). |
| **Decoys and quarantine** | Fake credentials that alert when opened; quarantine or freeze a pod in the kernel while a clean replacement starts. |
| **Dashboard** | Clusters, workloads, CVEs by reachability, policies, attacks, remediation timeline, multi-cluster (mTLS), SSO and roles. |
| **AI review and triage (optional)** | Claude reviews a profile before you enforce it, and rates what the shield observed (criticality, next actions) using a [knowledge base](hub/internal/knowledge/knowledge.json) of what eBPF can block, track and not see. It only advises: a person applies every action. |

What it **cannot** stop is just as important: memory corruption inside a
process, abuse of behaviour the profile allows, and code that runs entirely
inside an allowed interpreter. See the `limits` section of the knowledge base.

## Requirements

- Linux nodes, kernel ≥ 5.8 with BTF; **BPF LSM enabled** (`lsm=...,bpf`) for
  enforcement. Kernel ≥ 6.6 recommended (uprobe_multi).
- containerd, cgroup v2.
- Managed node pools (GKE, EKS, AKS) usually lack the BPF LSM: everything
  except watch/block still works there.

## Try it

Testing options, safe access and what to test: [docs/testing.md](docs/testing.md).
Using an AI coding agent? [SKILL.md](SKILL.md) tells it how to check your
nodes and install Paliha on any cluster, and links to a skill for
[reviewing profiles](skills/profile-review/SKILL.md) before you block.

**Local (kind):** a kind cluster named `shield-test` on a Linux host or VM
whose kernel has the BPF LSM, then:

```sh
make images deploy verify     # build, install hub + agents, run the phase gates
make demo                     # vulnerable demo workloads (Struts, Shellshock, PyYAML, zlib)
make acme-shop                # end-to-end: deploy, learn, protect, attack, remediate
make dashboard                # http://localhost:8080
```

**GCP (2 VMs, about $3.70 a day; stop them between tests):** [deploy/terraform/gcp](deploy/terraform/gcp/README.md)

```sh
make gcp-up gcp-deploy        # Terraform: 2 × e2-standard-2 with k3s and the BPF LSM
make gcp-boutique             # Online Boutique (11 services) next to the ACME shop
```

## Build and deploy

GitHub Actions (`.github/workflows/build.yml`) only **builds**: tests, lint,
multi-arch images, and the demo images. On a push to `main` it publishes
`ghcr.io/dekanayake/shield-agent` and `shield-hub` (tags `main`, `sha-<commit>`).
Nothing is deployed from CI. Deploy from your laptop:

```sh
deploy/scripts/deploy.sh --target gcp                  # build here, copy to the nodes over SSH
deploy/scripts/deploy.sh --target gcp --images ghcr    # use CI's images (tag main)
deploy/scripts/deploy.sh --target context --context my-cluster --images ghcr   # any cluster
deploy/scripts/deploy.sh --target kind                 # local kind cluster
```

## Layout

| Path | |
|---|---|
| `agent/` | Node agent (Go + eBPF C in `agent/bpf/`) |
| `hub/` | Hub: analysis, CRDs, API, dashboard, AI review/triage |
| `deploy/` | Helm charts, Kyverno policy, Terraform for a GCP test cluster, deploy script |
| `demo/acme-shop/` | Six-service demo shop with four vulnerable components |
| `poc/` | Earlier research: CVE analysis, test cases and harness |
| `skills/` | More specific skills for AI agents, linked from `SKILL.md` |
| `docs/` | Design, plan, pilot runbook, AI review and triage |

## ⚠️ Vulnerable demos

`demo/` and `poc/tests/cases/` deploy **deliberately vulnerable** software and
include working exploits for old, public CVEs, so the shield can be tested.
Run them only on disposable test clusters that are not reachable from the
internet.

## Contributing

Testing on real clusters and kernels is the most useful help right now. See
[CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability in Paliha
itself, see [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE). The eBPF programs in `agent/bpf/` are dual-licensed
[GPL-2.0-only](LICENSES/GPL-2.0.txt) or [BSD-2-Clause](LICENSES/BSD-2-Clause.txt),
as the kernel requires a GPL-compatible license for them.
