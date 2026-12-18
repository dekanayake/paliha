# AI triage

Claude rates what the shield observed for one workload (how critical, attack
or false positive, how far the attacker got) and suggests next actions. A
person applies or dismisses each action (dashboard → Attacks → **AI triage**).

## Knowledge base

`hub/internal/knowledge/knowledge.json` (served at `GET /api/v1/knowledge`) is
the shared reference for the hub and the model:

| Section | What it holds | Used by |
|---|---|---|
| `capabilities` (41) | What eBPF can **block** or **track**, the hook, whether this shield `enforced` / `tracked` / `not-built` it, what it means, base severity, MITRE ids, fitting actions, and a `match` rule | Hub tags each violation; model reads the meaning |
| `limits` (12) | What eBPF or this shield **cannot** block or see, why, an example, what compensates | Model lists the blind spots for the case |
| `actions` (20) | The only next steps allowed. `hub` set = the hub can carry it out (quarantine, freeze, set-mode, exclude, capture); empty = manual to-do | Schema enum; hub checks and applies |
| `rules` (13) | How to rate criticality (e.g. would-deny is worse than denied; decoy-opened is at least high; several recon programs in minutes = critical) | Model |
| `severity` | What critical … info mean | Model, people |

Edit it to teach the triage your environment (e.g. which workloads may call
public APIs). Replace it without rebuilding:
`kubectl -n shield-system create configmap shield-knowledge --from-file=knowledge.json=...`
and set `triage.knowledgeConfigMap: shield-knowledge`. The hub refuses to
start on a knowledge base with broken references or regular expressions.

## Flow

1. **Trigger:** **triage** button, `POST /api/v1/profiles/{ns}/{name}/triage`,
   or automatically on new violations with `triage.auto: true` (once per
   workload per `cooldown`, at most `maxPerHour` in total).
2. **Gather (hub, last 24 hours):** violations grouped by action, kind, path
   and process, each **tagged with knowledge-base capabilities**; attack
   records (trigger request line); CVEs seen loaded or executed; the profile,
   its drift and mode; running and quarantined pods; images.
3. **Prompt:** system = instructions + the whole knowledge base (about 9k
   tokens, prompt-cached, so repeat triages within 5 minutes pay ~5% for it);
   user = the observations inside `<observed>`, marked as data.
4. **Answer** (strict JSON schema; ids limited to the knowledge base):
   criticality, confidence, verdict (`attack`, `suspicious`, `false-positive`,
   `misconfiguration`), ATT&CK stage, summary, evidence (capability + detail),
   blind spots (limit + detail), actions (action, target, priority
   `now`/`today`/`later`, reason).
5. **Check:** unknown ids are dropped. Hub actions are checked:
   quarantine/freeze target must be a running, not yet quarantined pod of the
   workload; `exclude-entry` target must be in the profile; no mode change to
   the current mode; no `block` while the profile is learning; no capture if
   already on. Failures are shown as `invalid` with the reason.
6. **Decide:** hub actions `pending` → **apply** (checked again against the
   cluster; disruptive ones need a second click) or **dismiss**; manual
   actions `todo` → **done** or **dismiss**. Every decision goes on the
   workload's timeline with who made it.

## Safety

Same as the profile reviewer (`docs/ai-profile-reviewer.md`): advice only,
observations sent as data, strict schema, every action checked against the
cluster, IP addresses redacted by default, refusal fallback enabled.

## Cost

Per triage: ~9k system tokens (cached after the first within 5 minutes), the
observations (a few thousand tokens), and output including thinking. With
Claude Opus 5.5 an estimated $0.03–0.15 per triage; not measured yet. The
panel shows each triage's real tokens (input, cached, output). With
`triage.auto`, `maxPerHour: 20` caps the worst case at 480 triages a day.
