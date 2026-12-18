# Consequence-based test cases

For CVEs whose exact trigger we cannot reproduce (memory-corruption bugs found by
fuzzing, local privilege-escalation, etc.), we test the **consequence** — what the
attacker achieves and how it shows from outside — instead of the exact exploit.

## Consequence taxonomy (what the attacker achieves)
| Consequence | External symptom | Oracle |
|---|---|---|
| **rce** | attacker runs code | command output / marker in response |
| **crash-dos** | process dies → pod restarts → downtime | pod `restartCount` increments |
| **info-disclosure** | secret bytes leak | planted secret marker appears in output |
| **privesc** | unprivileged → root | a non-root worker reaches a root-only resource |
| **tampering** | integrity broken | a protected value changes |

## Fidelity labels (what a case actually proves) — the integrity rule
- **real-exploit** — the actual CVE trigger is reproduced (e.g. Struts, PyYAML, Shellshock).
- **public-poc** — a published reproducer / fuzz crash input is run.
- **consequence-sim** — the exact trigger is unknown; we build a service that genuinely
  produces the *impact* (a real crash, a real leak) and verify that impact.

**A `consequence-sim` case proves the impact class is real and testable — and later,
whether the guard contains that impact. It does NOT prove the specific CVE is
exploitable.** Never report a consequence-sim as a confirmed exploit of its CVE.

## Templates
| Template | Consequence | Status |
|---|---|---|
| `memory-crash/` | crash-dos | ✅ built & verified (real OOB write → SIGSEGV → pod restart 0→1 on minikube) |
| `privesc/` | privesc | TODO |
| `info-disclosure/` | info-disclosure | TODO |

## How the catalog uses this
`tests/test_catalog.csv` tags every CVE with `consequence` and `test_strategy`:
- `real-exploit(built)` / `real-exploit(authorable)` — build the actual attack (7,707 CVEs).
- `consequence-sim(<template>)` — map to a consequence template above (30,298 CVEs).

So all 38,005 have a test *path*; the ~12,009 tagged `rce-or-info(unknown)` have no usable
CWE and need manual triage before their strategy is trustworthy.

## Run the built consequence template
```
docker build -t shield-local/conseq-memory-crash:1 memory-crash/build/
tests/harness/load_image.sh shield-local/conseq-memory-crash:1
tests/harness/verify_attack.sh tests/consequence/memory-crash
```
