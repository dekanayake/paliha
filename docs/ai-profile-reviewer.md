# AI profile reviewer

Claude reviews a `BehaviorProfile` before it is enforced, and an admin applies
or dismisses each recommendation in the dashboard (Policies tab → **AI review**).

## Workflow

1. **Request:** an admin (or the app team owning the namespace) clicks
   **review**, or calls `POST /api/v1/profiles/{ns}/{name}/review`.
2. **Gather:** the hub sends Claude the profile (exec, connect, write,
   excluded, drift, mode, learning time), the workload's images, CVEs seen
   loaded or executed in it, and its violations of the last 24 hours.
3. **Review:** Claude returns structured JSON: a verdict (`ready`,
   `needs-changes`, `keep-learning`), a summary, and recommendations.
4. **Validate:** the hub keeps only actions it can check:

   | Action | Accepted only if | Applying it |
   |---|---|---|
   | `exclude` | the entry is in the profile | removes it and never learns it again |
   | `allow` | the entry is in the drift and the profile is not learning | adds it to the profile |
   | `set_mode` | mode is `learn` or `watch` | changes the mode (minimum learning time still applies) |
   | `note` | always | nothing to apply; dismiss when read |

   Anything else is shown as `invalid` (with the reason) or dropped. The
   reviewer can never switch a profile to `block`.
5. **Decide:** each recommendation stays `pending` until a person clicks
   **apply** or **dismiss**. Apply re-checks it against the profile as it is
   now (`409` if the profile moved on). Every decision goes on the workload's
   timeline (Remediation tab) with who made it.

## Safety

- **Advice only.** The model has no write access; the hub applies only what a
  person approves, and only the four checked actions above.
- **Prompt injection.** Program paths and addresses come from the workload,
  so an attacker can shape them. They are sent as data inside `<profile>`, the
  answer must match a strict JSON schema, and every recommendation is checked
  against the real profile.
- **Privacy.** With `reviewer.redactIPs: true` (default), IP addresses are
  replaced by labels (`<private-ip-1>`, `<public-ip-2>`, `<cloud-metadata-ip>`)
  before leaving the cluster and mapped back in the answer. Program paths,
  directories and image names are sent as they are.
- **Refusals.** Security content can trip a model's safety classifier; the
  hub enables Anthropic's server-side fallback for supported models, and shows
  a declined review as `failed`.

## Setup

```sh
kubectl -n shield-system create secret generic shield-hub-anthropic --from-literal=apiKey=sk-ant-...
helm upgrade --install shield-hub deploy/helm/shield-hub -n shield-system \
  --set reviewer.enabled=true            # model: claude-opus-5-5, effort: high
```

The hub needs outbound HTTPS to `api.anthropic.com`. Reviews are kept in
Postgres when it is enabled (last 300), otherwise in memory.

## Cost

One review is one request: a few thousand input tokens, and output tokens
that include the model's thinking (billed as output), likely 2,000–8,000 at
effort `high`. At Claude Opus 5.5 prices ($4 / $20 per million tokens) that is
an estimated $0.05–0.20 per review; not measured yet. Each review in the
dashboard shows its real token counts. Lower `reviewer.effort` to spend less.

## API

| Method | Path | |
|---|---|---|
| GET | `/api/v1/reviewer` | enabled, model, pending count per profile |
| GET | `/api/v1/reviews?namespace=&name=` | reviews, newest first |
| POST | `/api/v1/profiles/{ns}/{name}/review` | start a review (runs in the background) |
| POST | `/api/v1/profiles/{ns}/{name}/recommendation` | `{"review": id, "id": n, "decision": "apply" \| "dismiss", "note": ""}` |
