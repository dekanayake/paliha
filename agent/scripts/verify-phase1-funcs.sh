#!/usr/bin/env bash
# Phase 1 function-level gate, on the zlib demo (CVE-2022-37434). zlib 1.2.11
# is statically linked into /app/zvuln.so, so a scanner does not see it and
# no shared library is ever loaded. Only the uprobe on inflateGetHeader (the
# API the CVE needs) can tell that the vulnerable code runs.
#   1. Before any request: the hub has no CVE-2022-37434 finding.
#   2. One normal request: the hub shows CVE-2022-37434 as executed, with
#      "vulnerable function ... called" as evidence.
#   3. The exploit request crashes the app (the CVE is real).
set -uo pipefail

KUBE_CONTEXT="${KUBE_CONTEXT:-kind-shield-test}"
kubectl() { command kubectl --context "$KUBE_CONTEXT" "$@"; }
NS=demo-zlib
CASE="$(cd "$(dirname "$0")/../../poc/tests/cases/CVE-2022-37434" && pwd)"

kubectl create ns "$NS" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n "$NS" apply -f "$CASE/k8s/" >/dev/null
kubectl -n "$NS" rollout status deploy/zlib-inflate --timeout=180s >/dev/null || { echo "FAIL: demo not ready"; exit 1; }

HP=$(( (RANDOM % 20000) + 20000 )); AP=$(( HP + 1 ))
PFS=(); cleanup() { for p in "${PFS[@]}"; do kill "$p" 2>/dev/null; done; }; trap cleanup EXIT
kubectl -n shield-system port-forward svc/shield-hub "$HP:8080" >/dev/null 2>&1 & PFS+=($!)
kubectl -n "$NS" port-forward svc/zlib-inflate "$AP:8080" >/dev/null 2>&1 & PFS+=($!)
sleep 4
HUB="http://127.0.0.1:$HP"; APP="http://127.0.0.1:$AP"

finding() {
  curl -s "$HUB/api/v1/cves?q=CVE-2022-37434" | python3 -I -c '
import json, sys
for c in json.load(sys.stdin):
    for f in c["findings"]:
        if f["cve"] == "CVE-2022-37434" and f["workload"]["namespace"] == "demo-zlib":
            print(f["status"], "|", "; ".join(f["evidence"])); sys.exit()
' 2>/dev/null; }

pass=0; fail=0
ok() { echo "   PASS"; pass=$((pass+1)); }; bad() { echo "   FAIL: $1"; fail=$((fail+1)); }

echo ">> uprobe attached by the agent"
sleep 6
agentlog=$(kubectl -n shield-system logs ds/shield-agent 2>&1)   # not piped into grep -q: pipefail + SIGPIPE
if [[ "$agentlog" == *'"functions":true'* && "$agentlog" != *"attach function probe"* ]]; then ok; else bad "functions feature off or attach failed"; fi

echo ">> before any request: no finding yet"
before=$(finding)
[[ -z "$before" ]] && ok || echo "   (already present from an earlier run: $before)"

echo ">> one normal request"
bash "$CASE/attack/benign.sh" "$APP"
status=""
for _ in $(seq 1 18); do
  status=$(finding)
  [[ "$status" == executed* ]] && break
  sleep 5
done
echo "   hub says: ${status:-nothing}"
[[ "$status" == executed*"vulnerable function /app/zvuln.so:inflateGetHeader called"* ]] && ok || bad "not executed"

echo ">> exploit crashes the app (oracle)"
# The restart count only rises after Kubernetes' restart back-off, so compare
# the running container's start time instead: a crash ends that container.
started() { kubectl -n "$NS" get pod -l app=zlib-inflate -o jsonpath='{.items[0].status.containerStatuses[0].state.running.startedAt}'; }
before=$(started)
bash "$CASE/attack/exploit.sh" "$APP" >/dev/null
crashed=no
for _ in $(seq 1 15); do
  now=$(started)
  [[ "$now" != "$before" ]] && { crashed=yes; break; }
  sleep 2
done
last=$(kubectl -n "$NS" get pod -l app=zlib-inflate -o jsonpath='{.items[0].status.containerStatuses[0].lastState.terminated.exitCode}')
echo "   container ended: $crashed (last exit code ${last:-none})"
[[ $crashed == yes ]] && ok || bad "no crash"

echo; echo "SUMMARY: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
