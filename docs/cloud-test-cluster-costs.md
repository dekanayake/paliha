# Cloud test cluster: options and costs

As of 2026-12-04 (Oracle section corrected 2026-12-05 from Oracle's own page).
Google and AWS prices are **approximate**, from memory, not live lookups. US regions (Google `us-central1`, AWS `us-east-1`). Confirm with each
provider's pricing calculator before relying on them.

## Goal

A 2-node Kubernetes cluster to test the eBPF runtime shield outside the local
Colima VM.

## Requirements

- **Plain VMs, not managed Kubernetes** (GKE / EKS / OKE). The shield needs the
  BPF LSM, which usually means adding `bpf` to the kernel boot parameter
  `lsm=`. Managed node pools do not let you change kernel boot settings easily.
- **Ubuntu 24.04** (kernel 6.8, `CONFIG_BPF_LSM=y`). Enable it on each VM:
  ```
  echo 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX lsm=lockdown,capability,landlock,yama,apparmor,bpf"' \
    | sudo tee /etc/default/grub.d/90-bpf-lsm.cfg
  sudo update-grub && sudo reboot
  cat /sys/kernel/security/lsm   # must end in ",bpf"
  ```
- **k3s** as Kubernetes. Its default network plugin (Flannel) does not use
  eBPF, so it does not conflict with the shield.
  - VM 1: `curl -sfL https://get.k3s.io | sh -`
  - VM 2: `curl -sfL https://get.k3s.io | K3S_URL=https://<vm1>:6443 K3S_TOKEN=<token> sh -`
    (token: `sudo cat /var/lib/rancher/k3s/server/node-token` on VM 1)
- Images pushed to a free registry (GitHub Container Registry or Docker Hub),
  then `make deploy` against the new cluster.

## Provider options

| Provider | What you get | Enough for 2 nodes? | Catch |
|---|---|---|---|
| **Oracle Cloud (Always Free)** — *checked on Oracle's page 2026-12-05* | Ampere A1 ARM: **2 OCPUs + 12 GB RAM in total** (1,500 OCPU hours + 9,000 GB hours a month), **at most 2 ARM VMs**. Plus up to 2 AMD Micro VMs (1/8 OCPU, 1 GB). 200 GB block storage in total. No end date. | Just: 2 VMs of **1 OCPU / 6 GB** each. Enough for k3s + the shield + small demos; Trivy scans will be slow. | Needs **ARM64 images** (`make images-multiarch`). Popular regions often have no ARM capacity; retry. Idle VMs can be reclaimed (see below). Older guides still say 4 OCPU / 24 GB; that is out of date. |
| **Google Cloud** | $300 credit for new accounts, valid 90 days. The always-free e2-micro (1 GB) is too small. | 2 × `e2-standard-2` (2 vCPU / 8 GB) | Credit expires; set a budget alert. |
| **AWS** | New accounts (since mid-2025): up to about $200 in credits for 6 months. The always-free micro instances (1 GB) are too small. | 2 × `t3.medium` (2 vCPU / 4 GB) | Less credit; credits expire. |

## Cost: running 24/7

| Item | Google, 2 × `e2-standard-2` | AWS, 2 × `t3.medium` |
|---|---|---|
| Machines, on demand | ~$98 / month (≈ $0.067/hr each) | ~$61 / month (≈ $0.042/hr each) |
| Machines, Spot | ~$59 / month (≈ $0.0402/hr each, Google Spot page) | ~$18–25 / month |
| Disks, 2 × 30 GB (charged even when stopped) | ~$6 / month | ~$5 / month |
| Public IPv4 address (charged while in use) | ~$7 / month | ~$7 / month |
| **Total, on demand** | **~$111 / month** | **~$73 / month** |
| **Total, Spot** | **~$72 / month** | **~$30–37 / month** |

## Cost: running only while testing (VMs stopped otherwise)

While stopped you pay only for the disks. Running hours add the machines and
their IPs.

| | Google | AWS |
|---|---|---|
| While stopped (disks only) | ~$6 / month | ~$5 / month |
| Per hour running, on demand (both VMs + IPs) | ~$0.14 / hour | ~$0.09 / hour |
| Per hour running, Spot | ~$0.09 / hour | ~$0.04 / hour |

| Hours running per month | Google, on demand | Google, Spot | AWS, on demand | AWS, Spot |
|---|---|---|---|---|
| 20 h (a few sessions) | ~$9 | ~$8 | ~$7 | ~$6 |
| 50 h (~2–3 h on weekdays) | ~$13 | ~$11 | ~$10 | ~$7 |
| 88 h (~4 h on weekdays) | ~$19 | ~$14 | ~$13 | ~$8 |
| 160 h (~8 h on weekdays) | ~$29 | ~$21 | ~$20 | ~$11 |

With the credits (Google $300 for 90 days, AWS about $100–200 for 6 months),
any of these costs **$0** until the credits run out.

## What stopping and starting means for the shield

- **Comes back on its own:** k3s (starts at boot), the BPF LSM boot setting,
  all pods, and `BehaviorProfile` / `ReachabilityReport` objects (stored in
  Kubernetes).
- **Lost on each stop:**
  - The hub's observations and violation history. They are kept in memory until
    the Postgres store (Phase 4 / batch 4). Agents resend what they see within a
    few minutes.
  - The cluster address. An ephemeral public IP changes on every start.
    - A reserved static IP avoids it but costs ~$3.60 / month each, even stopped.
    - Cheaper: a start script that reads the new IP and updates the kubeconfig.
- **Spot catches:** a Spot VM can be reclaimed mid-session, and sometimes there
  is no capacity at start time. If so, start it on demand that time.

## Keeping it cheap

1. **Stop the VMs** when not testing (disks still cost; machines do not).
2. **Use ephemeral public IPs**, not reserved / Elastic IPs (those are charged
   even when unused).
3. **Set a budget alert on day one**, e.g. $20, on both clouds.
4. **No load balancers or NAT gateways.** Use `kubectl port-forward`. One AWS
   NAT gateway alone is ~$32 / month.
5. **Delete VMs and disks** when finished; stopped disks keep costing.

Trivy database downloads and image pulls are incoming traffic, which is free
on both clouds. Outgoing traffic for testing is cents.

## Recommendation

- **Now:** Google Cloud on demand with the $300 credit, 2 × `e2-standard-2`,
  stopped between tests. Current x86 images work as they are. Usage
  ~$13–19 / month, all covered by the credit for 90 days.
- **After the credit:** Spot saves less on Google than first thought (~$11–14 / month at 50–88 test hours vs ~$13–19 on demand).
- **$0 long-term:** Oracle Always Free ARM: 2 VMs of 1 OCPU / 6 GB. ARM64 images
  are built with `make images-arm64` / `make images-multiarch`.

## Google Cloud details (checked 2026-12-05)

- **Free Trial:** $300 Welcome credit, valid **90 days** from sign-up, for people
  who have never been paying Google Cloud / Maps / Firebase customers. Only the
  first billing account gets it. The trial billing account **auto-closes** when
  the credit is used or the 90 days pass, and **you are not charged unless you
  manually upgrade** to a paid account. Upgrading does not extend the 90 days.
  No GPUs during the trial. (Google docs: free-cloud-features)
- **e2-standard-2, us-central1:** on demand **$0.0670/hr** (~$48.92 / month,
  several price trackers); Spot **$0.040212/hr** (Google's Spot VM pricing page).
- **External IPv4 in use:** **$0.005/hr** (Google's Feb 2024 pricing notice).
- **Balanced persistent disk:** ~**$0.10 per GB-month** in us-central1 (third-party
  tracker; Google's own page not retrieved).
- Correction: earlier versions of this doc assumed Spot at ~$0.02/hr; Google's
  page says ~$0.040/hr, so Spot saves about 40%, not 70%.
- AWS figures in this doc are still from memory and **not yet checked**.

## Oracle Always Free details (from Oracle's page, read 2026-12-05)

Source: https://docs.oracle.com/en-us/iaas/Content/FreeTier/resourceref.htm

- **ARM (VM.Standard.A1.Flex):** "the first 1,500 OCPU hours and 9,000 GB hours
  per month", "equivalent to 2 OCPUs and 12 GB of memory"; "one or two" A1
  instances, 2 OCPUs total.
- **AMD Micro (VM.Standard.E2.1.Micro):** up to 2 VMs, 1/8 OCPU and 1 GB each.
  Too small for a Kubernetes node.
- **Storage:** 200 GB block storage in total (boot + block volumes), 5 backups.
  Minimum boot volume is 47 GB in one section of the page and 50 GB in another;
  either way about 4 boot volumes use all 200 GB.
- **Idle reclaim:** a VM counts as idle if, over 7 days, 95th-percentile CPU
  is below 20%, network below 20%, and (A1 only) memory below 20%. Users report
  an email warning first, then the VM is stopped; it can be restarted if the
  shape has capacity.
- **Duration:** no end date for Always Free resources. The 30-day trial credit
  is separate.
- Older guides (and earlier versions of this doc) said 4 OCPU / 24 GB and up to
  4 ARM VMs. Oracle's current page says 2 OCPU / 12 GB.

## Planned helper scripts (not written yet)

- `cloud-up.sh`: start both VMs, read the new public IP, update the kubeconfig.
- `cloud-down.sh`: stop both VMs.

A test session then is: `cloud-up.sh` → `make deploy verify` → `cloud-down.sh`.
