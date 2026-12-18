# Vulnerability test cases (independent)

Each test case deploys a **vulnerable image/service on Kubernetes**, fires a **real
attack**, and checks the attack lands while benign traffic still works. Each case is
**self-contained** and proves one CVE is really exploitable. No guards, no guard layers.

## Contents
- `SCHEMA.md` — the test-case spec (files, `case.env` keys, the oracle).
- `test_catalog.csv` — all **38,005** container-relevant CVEs (2015–2025, Crit/High/Med)
  as a catalog. Columns: `cve, year, severity, kind, product, cwes,
  exploit_source_guess, case_built, case_dir, attack_how, verify_how`.
  **The catalog does NOT contain working exploits** — NVD publishes none. `attack_how`
  and `verify_how` are real only where `case_built=yes` (a built case dir); otherwise TODO.
- `harness/verify_attack.sh` — generic runner: deploy → benign + exploit → verdict → teardown.
- `cases/<CVE-ID>/` — one fully-built, runnable case (real attack + verify).

## Where "how to attack / how to verify" lives
Not in the CSV. It lives in a **built case directory**: `attack/exploit.sh` (the attack),
`attack/benign.sh` + `case.env` oracle (the verify). Only CVEs with `case_built=yes`
have these. To build more, you need a vulnerable image + a working exploit (from vulhub,
Exploit-DB, Metasploit, or a fuzz/distro PoC) + an oracle.

## Catalog reality (the honest funnel)
- 38,005 CVEs are in scope (server-app + Linux base-image/kernel).
- ~8,151 belong to product families with repro tooling (vulhub); ~1,114 are Linux libs
  with fuzz/distro PoCs. The rest (~28,740) have no known ready exploit (`none-known`).

## Two independent phases
- **Phase A — `harness/verify_attack.sh`** : deploy the vulnerable service, run the
  attack, confirm it lands and benign works. No guard. (Built now.)
- **Phase B — `harness/verify_guard.sh`** : a SEPARATE, standalone run that deploys the
  SAME service + the guard, replays the SAME `attack/exploit.sh`, and passes only if the
  attack is averted and benign still works. (Stub until the guard exists.)

They share only the static attack files; neither reads the other's state.

## Built & verified cases (Phase A)
| CVE | What | In catalog? | Phase A |
|---|---|---|---|
| CVE-2017-5638 | Struts2 S2-045 OGNL RCE | yes (2017) | ✅ ran `id` as root on k8s |
| CVE-2014-6271 | Shellshock (bash via CGI) | no — 2014, pre-window | ✅ dumped `/etc/passwd` on k8s |

Note: CVE-2014-6271 predates the 2015–2025 catalog window, so it is an extra Linux
demonstrator and does not appear as a row in `test_catalog.csv`.

## Run (any local cluster — cluster-agnostic)
The cases use only `kubectl apply` + `kubectl port-forward`, so they run on **kind,
minikube, or any local Kubernetes**. The only cluster-specific step is loading the
image into the node, handled by `harness/load_image.sh` (auto-detects kind vs minikube).

Pick ONE local cluster:
```
# option A — kind
kind create cluster --name shield-test

# option B — minikube
minikube start --driver=docker --profile shield-local
```
Then, for each case:
```
tests/harness/load_image.sh piesecurity/apache-struts2-cve-2017-5638
tests/harness/verify_attack.sh tests/cases/CVE-2017-5638

tests/harness/load_image.sh vulnerables/cve-2014-6271
tests/harness/verify_attack.sh tests/cases/CVE-2014-6271
```
Both cases are verified PASS on **kind (k8s v1.33.1)** and **minikube (k8s v1.32.0)**.
