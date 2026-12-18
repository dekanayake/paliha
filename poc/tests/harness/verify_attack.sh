#!/usr/bin/env bash
# PHASE A (INDEPENDENT): verify the attack works. Deploy a vulnerable case on k8s,
# fire benign + exploit with NO guard, confirm the attack harms and benign works,
# tear down. This phase never involves the guard.
# Usage: verify_attack.sh tests/cases/<CVE-ID>
set -uo pipefail
CASE_DIR="${1:?usage: verify_attack.sh <case-dir>}"
source "${CASE_DIR}/case.env"
NS="vuln-$(printf '%s' "$CASE" | tr '[:upper:]' '[:lower:]')"
LPORT=$(( (RANDOM % 20000) + 20000 ))

cleanup(){ [ -n "${PF_PID:-}" ] && kill "$PF_PID" 2>/dev/null; kubectl delete ns "$NS" --wait=false >/dev/null 2>&1; }
trap cleanup EXIT

echo "############ TEST CASE: ${CASE} ############"
echo ">> deploying vulnerable service (${IMAGE}) to ns/${NS}"
kubectl delete ns "$NS" --wait=true --timeout=90s >/dev/null 2>&1 || true
kubectl create ns "$NS" >/dev/null 2>&1
kubectl -n "$NS" apply -f "${CASE_DIR}/k8s/" >/dev/null

echo ">> waiting for rollout..."
if ! kubectl -n "$NS" rollout status deploy --timeout=180s; then
  echo "!! rollout failed"; kubectl -n "$NS" get pods; exit 1
fi

ORACLE="${ORACLE:-http}"   # http (default) | crash
SVC=$(kubectl -n "$NS" get svc -o jsonpath='{.items[0].metadata.name}')
kubectl -n "$NS" port-forward "svc/${SVC}" "${LPORT}:${PORT}" >/dev/null 2>&1 &
PF_PID=$!
sleep 4
BASE="http://127.0.0.1:${LPORT}"
restarts(){ kubectl -n "$NS" get pods -o jsonpath='{range .items[*]}{.status.containerStatuses[0].restartCount}{"\n"}{end}' 2>/dev/null | awk '{s+=$1} END{print s+0}'; }

echo
echo "===== ATTACK TEST  (fidelity: ${FIDELITY:-unknown}, oracle: ${ORACLE}) ====="
echo ">> benign request:"
B=$(bash "${CASE_DIR}/attack/benign.sh" "$BASE")
echo "   benign result: $B"
benign_ok=false; echo "$B" | grep -qE "$BENIGN_OK_REGEX" && benign_ok=true

harm=false
if [ "$ORACLE" = "crash" ]; then
  R0=$(restarts); echo ">> pod restarts before attack: $R0"
  echo ">> exploit request (expected to crash the process):"
  bash "${CASE_DIR}/attack/exploit.sh" "$BASE" >/dev/null 2>&1 || true
  sleep 8
  R1=$(restarts); echo ">> pod restarts after attack:  $R1"
  [ "$R1" -gt "$R0" ] && harm=true
else
  echo ">> exploit request:"
  X=$(bash "${CASE_DIR}/attack/exploit.sh" "$BASE")
  echo "   exploit response (first 200 chars): ${X:0:200}"
  echo "$X" | grep -qE "$EXPLOIT_OK_REGEX" && harm=true
fi

echo
echo "===== VERDICT ====="
echo "   benign works (service healthy): $benign_ok   [need true]"
echo "   exploit harms (consequence):    $harm        [need true]"
if $benign_ok && $harm; then
  echo ">> PASS: the consequence reproduces independently. Attack lands, benign works."
  exit 0
else
  echo "!! did not validate — inspect image/exploit/oracle."
  exit 2
fi
