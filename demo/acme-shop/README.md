# ACME Shop: vulnerable to remediated, end to end

A six-service online shop with four known-vulnerable components, run
through the shield's whole workflow. Every step shows up in the hub
dashboard's **Remediation** tab (filter `acme-shop`).

```
customers ──> storefront (gateway) ──┬─> catalog   Java / Struts 2.3     CVE-2017-5638  RCE via Content-Type
                                     ├─> orders    Python / PyYAML 3.13  CVE-2017-18342 RCE via YAML import ──> orders-db (Postgres)
                                     ├─> invoices  bash CGI (Debian 7)   CVE-2014-6271  Shellshock
                                     └─> media     zlib 1.2.11 (static)  CVE-2022-37434 heap overflow
loadgen: steady customer traffic through the storefront
```

`orders` has a decoy: fake AWS credentials mounted at `/root/.aws/credentials`.

## Run

```bash
demo/acme-shop/build.sh          # v1 (vulnerable) and v2 (patched) images, ~5 min
make acme-shop                   # = demo/acme-shop/run.sh all, ~25 min (mostly Trivy scans)
make dashboard                   # then open the Remediation tab
```

Or one stage at a time: `run.sh deploy | learn | protect | attack | remediate | verify | clean`.

## What happens, and what the dashboard shows

| Stage | Action | Remediation tab |
|---|---|---|
| deploy, learn | Shop runs with customer traffic. Trivy scans every image; agents see what runs and loads. Function tracing finds zlib's `inflateGetHeader` running in media (statically linked, invisible to the scanner). | 4 issues **reachable**, `detected` events with evidence (`module yaml imported`, `program file bash mapped`, `struts2-core jar opened`, `vulnerable function … called`) |
| protect | Decoy on orders (quarantine on open), attack recorder on the backends, block mode on the five app services. | issues **guarded**; `profile-changed` events |
| attack | Through the storefront: Struts RCE, Shellshock, YAML RCE, YAML exfiltration connect, YAML read of the AWS key, zlib overflow. | `attack-refused` events (exec `/bin/bash` by java, `/bin/cat` by the CGI, `/usr/bin/id` by python, connect 203.0.113.10:443); `decoy-opened`; `quarantined` (automatic, by the decoy); `container-restarted` for media (memory corruption is not stopped by block mode) |
| remediate | Quarantined pod deleted after investigation (AttackRecords kept). orders → PyYAML 5.4.1 + `safe_load`; invoices → Debian 12 (bash 5.2); media → zlib 1.2.13. Each re-learns for 90 s, then blocks again. Catalog has no patched build: it stays guarded. | `image-changed` events, profiles to learn and back to block |
| verify | The new images are scanned; the same attacks run again. | orders, invoices, media **fixed** (`fixed` event: old → new image, confirmed by the scan or by the function no longer running); catalog still **guarded** with its attacks refused |

The attack responses show what each layer did, e.g. the YAML RCE returns
`Operation not permitted: 'id'` (the kernel refused the exec) and the key
theft returns the *fake* key (the decoy gave the intruder away).

## Notes

- Remediation tracks reachable CRITICAL and HIGH findings (hub flag
  `--remediation-min-severity`), plus anything found by function tracing.
  The base images carry many more findings (old Debian / Python); they show
  as reachable issues next to the four headline CVEs.
- Trivy runs in `rootfs` mode (`make trivy`): scan jobs run inside a copy of
  the workload's image, so images loaded with `kind load` are scanned too.
- A new version behaves differently from the old one (other programs and
  paths). Rolling out a patch into a workload in block mode would refuse the
  new version's programs; `remediate` re-learns first.
