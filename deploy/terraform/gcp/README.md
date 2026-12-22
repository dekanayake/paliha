# GCP test cluster (Terraform)

2 × `e2-standard-2` (2 vCPU / 8 GB, 30 GB disk) Ubuntu 24.04 VMs in one zone, running
k3s with the BPF LSM turned on. About **$111 / month** if left running 24/7,
about $20 / month at 4 hours every weekday. Without Online Boutique,
`machine_type = "e2-medium"` (4 GB) is enough: about $62 / month 24/7
(see `docs/cloud-test-cluster-costs.md`).

## What it creates

| Resource | Cost |
|---|---|
| VPC `shield-vpc`, subnet `10.10.0.0/24`, 2 firewall rules | free |
| Firewall: SSH (22) + Kubernetes API (6443) from `admin_cidr` only | free |
| `shield-server` (k3s control plane + workloads), `shield-worker` | ~$48.90 / month each (`e2-standard-2`, $0.067/hr) |
| 2 × 30 GB `pd-balanced` boot disks | ~$6 / month, charged even when stopped |
| 2 × ephemeral public IPs | ~$7.30 / month while running |
| Budget alert (only if `billing_account_id` is set) | free |

No load balancer, NAT gateway or VM service account. The demo pods are
deliberately vulnerable; nothing but SSH and the API is reachable, and only from
your IP.

## One-time setup

```sh
brew install --cask google-cloud-sdk
gcloud auth application-default login        # Terraform uses these credentials
cp terraform.tfvars.example terraform.tfvars # set project_id and admin_cidr
```

## Use (from the repo root)

```sh
make gcp-up          # terraform apply, then wait for k3s (~5 min) and write ~/.kube/shield-gcp.yaml
make gcp-deploy      # build images, copy them to both nodes over SSH, helm install hub + agent
make gcp-dashboard   # http://localhost:8080
make gcp-down        # delete everything (stops all charges)
```

### Testing the AI reviewer and triage

```sh
export ANTHROPIC_API_KEY=...       # your shell only; make puts it in a Secret via stdin
make gcp-deploy                    # hub with reviewer + triage (TRIAGE_AUTO=true for auto triage)
                                   # IMAGES=ghcr: use CI-built images instead of building here
demo/acme-shop/build.sh            # demo images, once
make gcp-acme-shop STAGE=deploy    # then STAGE=learn, protect, attack (one at a time)
make gcp-boutique                  # Online Boutique: 11 normal services (false-positive test)
make gcp-triage-check              # AI triage of catalog, invoices, orders: expected attack, high/critical
make gcp-dashboard                 # Attacks → AI triage, Policies → AI review
```

Each triage or review is one Claude request (an estimated $0.03–0.20 each).
The VMs reach `api.anthropic.com` through their public IPs; no NAT needed.

Use the cluster with kubectl:
`export KUBECONFIG=$HOME/.kube/config:$HOME/.kube/shield-gcp.yaml` and
`kubectl --context shield-gcp ...`. Other images (demos):
`deploy/terraform/gcp/load-images.sh shield-local/acme-media:1 ...`.

If your home IP changes, update `admin_cidr` and run `terraform apply` again.
After a VM stop/start the public IP changes: run `make gcp-kubeconfig`.

## Troubleshooting

Boot log on a node: `ssh shield@<ip> sudo tail -50 /var/log/shield-startup.log`.
`cat /sys/kernel/security/lsm` must end in `,bpf`.

The k3s join token is in the VM metadata and the local Terraform state; both
are visible to anyone with access to the project or this folder. Fine for a test
cluster, not for production.
