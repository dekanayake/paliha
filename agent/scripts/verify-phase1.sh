#!/usr/bin/env bash
# Phase 1 exit gate: the dashboard API shows which CVEs actually run.
#   1. Shellshock demo: fire the real CVE-2014-6271 attack (bash via CGI);
#      the hub must mark CVE-2014-6271 in package bash as "executed".
#   2. The hub must have at least one ReachabilityReport for the workload.
set -euo pipefail

KUBE_CONTEXT="${KUBE_CONTEXT:-kind-shield-test}"
kubectl() { command kubectl --context "$KUBE_CONTEXT" "$@"; }
HUB_NS=shield-system
DEMO_NS=demo-shellshock
POC="$(cd "$(dirname "$0")/../../poc" && pwd)"
LP=$(( (RANDOM % 20000) + 20000 ))
HP=$(( LP + 1 ))

cleanup() { kill ${PF1:-} ${PF2:-} 2>/dev/null || true; }
trap cleanup EXIT

kubectl -n "$DEMO_NS" port-forward svc/shellshock "$LP:80" >/dev/null 2>&1 & PF1=$!
kubectl -n "$HUB_NS" port-forward svc/shield-hub "$HP:8080" >/dev/null 2>&1 & PF2=$!
sleep 4

echo ">> firing CVE-2014-6271 against $DEMO_NS"
bash "$POC/tests/cases/CVE-2014-6271/attack/exploit.sh" "http://127.0.0.1:$LP" | head -c 120; echo

echo ">> waiting for agent flush + hub analysis (up to 90s)"
status=""
for _ in $(seq 1 18); do
  status=$(curl -s "http://127.0.0.1:$HP/api/v1/cves?q=CVE-2014-6271" | python3 -I -c '
import json, sys
for c in json.load(sys.stdin):
    for f in c["findings"]:
        if f["cve"] == "CVE-2014-6271" and f["package"] == "bash":
            print(f["status"], "|", "; ".join(f["evidence"])); sys.exit()
' || true)
  [[ "$status" == executed* ]] && break
  sleep 5
done
echo "   hub says: ${status:-nothing}"

reports=$(kubectl -n "$DEMO_NS" get reachabilityreports -o name 2>/dev/null | wc -l | tr -d ' ')
echo "   ReachabilityReports in $DEMO_NS: $reports"

if [[ "$status" == executed* && "$reports" -ge 1 ]]; then
  echo "PASS: CVE-2014-6271 (bash) shown as executed, with evidence"
else
  echo "FAIL"; exit 1
fi
