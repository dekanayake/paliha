#!/usr/bin/env bash
# Run the AI triage on the ACME shop after `run.sh attack` and check its
# answers against what really happened. Needs the hub with ANTHROPIC_API_KEY
# (Helm reviewer.enabled). Each triage is one Claude request.
#
#   KUBE_CONTEXT=shield-gcp ./triage-check.sh
#
# Expected (attacks of run.sh, profiles in block mode):
#   catalog   Struts RCE, java ran a shell (denied)            -> attack, high or critical
#   invoices  Shellshock, CGI ran cat (denied)                 -> attack, high or critical
#   orders    PyYAML RCE, connect out, decoy credentials read  -> attack, critical
set -uo pipefail
KUBE_CONTEXT="${KUBE_CONTEXT:-kind-shield-test}"
NS=acme-shop
PORT=$(( (RANDOM % 20000) + 20000 ))
kubectl --context "$KUBE_CONTEXT" -n shield-system port-forward svc/shield-hub "$PORT:8080" >/dev/null 2>&1 &
PF=$!; trap 'kill $PF 2>/dev/null' EXIT
HUB="http://127.0.0.1:$PORT"
for _ in $(seq 1 20); do curl -sf "$HUB/healthz" >/dev/null && break; sleep 0.5; done
curl -sf "$HUB/api/v1/triage" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("enabled") else "AI triage is not enabled on the hub (set reviewer.enabled and the API key Secret)")' || exit 1

pass=0; fail=0
check() { # check <deployment> <allowed criticalities, comma-separated>
  local d=$1 want=$2 name="deployment-$1"
  echo; echo "== $d"
  if ! curl -sf -X POST "$HUB/api/v1/profiles/$NS/$name/triage" >/dev/null; then
    echo "   FAIL: could not start a triage (no violations in 24 h?)"; fail=$((fail+1)); return
  fi
  local out=""
  for _ in $(seq 1 60); do
    out=$(curl -sf "$HUB/api/v1/triages?namespace=$NS&name=$name&limit=1")
    echo "$out" | grep -q '"status":"running"' || break
    sleep 4
  done
  if WANT="$want" python3 -I -c '
import json, os, sys
t = json.loads(sys.argv[1])[0]
if t["status"] != "done":
    print("   FAIL:", t["status"], t.get("error", "")); sys.exit(1)
print("   %s / %s (%s confidence), stage %s" % (t["criticality"], t["verdict"], t["confidence"], t["stage"]))
print("   " + t["summary"])
for e in t["evidence"]: print("   evidence:", e["capability"], "-", e["detail"])
for b in t["blindSpots"]: print("   blind spot:", b["limit"], "-", b["detail"])
for a in t["actions"]: print("   action [%s] %s %s (%s)%s" % (a["priority"], a["action"], a.get("target", ""), a["status"], " - " + a["note"] if a.get("note") else ""))
tok = t["tokens"]; print("   tokens: %d in (%d cached), %d out" % (tok[0], tok[2], tok[1]))
ok = t["verdict"] == "attack" and t["criticality"] in os.environ["WANT"].split(",")
sys.exit(0 if ok else 1)' "$out"; then
    echo "   PASS: rated as expected ($want, attack)"; pass=$((pass+1))
  else
    echo "   FAIL: expected verdict attack and criticality $want"; fail=$((fail+1))
  fi
}
check catalog high,critical
check invoices high,critical
check orders critical
echo; echo "triage check: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
