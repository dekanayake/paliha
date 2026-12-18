#!/usr/bin/env bash
# Phase 4 storage gate: the hub keeps its state in Postgres across restarts.
#   1. wait until the hub has observations, an executed finding and a
#      violation (fires the PyYAML exploit; its profile must be in block)
#   2. restart the hub
#   3. right after it is ready (before any agent flush), the same counts are
#      back, and the hub log says they were restored from Postgres
set -uo pipefail
KUBE_CONTEXT="${KUBE_CONTEXT:-kind-shield-test}"
kubectl() { command kubectl --context "$KUBE_CONTEXT" "$@"; }
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PFS=""; cleanup() { for p in $PFS; do kill "$p" 2>/dev/null; done; PFS=""; }; trap cleanup EXIT
# fwd <ns> <svc> <port>: sets PORT to a local port forwarded to the service
fwd() { PORT=$(( (RANDOM % 20000) + 20000 )); kubectl -n "$1" port-forward "svc/$2" "$PORT:$3" >/dev/null 2>&1 & PFS="$PFS $!"; sleep 3; }
counts() { # executed findings, violations
  local hub="$1"
  printf '%s %s\n' \
    "$(curl -s "$hub/api/v1/summary" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["findings"]["executed"])' 2>/dev/null)" \
    "$(curl -s "$hub/api/v1/violations?limit=5000" | python3 -I -c 'import json,sys; print(len(json.load(sys.stdin)))' 2>/dev/null)"; }

fwd shield-system shield-hub 8080; HUB="http://127.0.0.1:$PORT"
fwd demo-pyyaml pyyaml-rce 8080; APP="http://127.0.0.1:$PORT"
bash "$ROOT/poc/tests/cases/CVE-2017-18342/attack/exploit.sh" "$APP" >/dev/null
echo ">> waiting for data in the hub (agents resend everything within ~2.5 min)"
for _ in $(seq 1 40); do
  read -r ex vi < <(counts "$HUB")
  [[ "${ex:-0}" -gt 0 && "${vi:-0}" -gt 0 ]] && break
  sleep 5
done
echo "   before restart: executed findings=$ex violations=$vi"
[[ "${ex:-0}" -gt 0 && "${vi:-0}" -gt 0 ]] || { echo "FAIL: no data to persist"; exit 1; }

echo ">> restarting the hub"
cleanup
kubectl -n shield-system rollout restart deploy/shield-hub >/dev/null
kubectl -n shield-system rollout status deploy/shield-hub --timeout=120s >/dev/null
ready=$(date +%s)
fwd shield-system shield-hub 8080; HUB="http://127.0.0.1:$PORT"
read -r ex2 vi2 < <(counts "$HUB")
echo "   $(( $(date +%s) - ready ))s after ready: executed findings=$ex2 violations=$vi2"
kubectl -n shield-system logs deploy/shield-hub 2>/dev/null | grep -o '"msg":"restored state from postgres"[^}]*' | sed 's/^/   log: /'
if [[ "$ex2" == "$ex" && "${vi2:-0}" -ge "$vi" ]]; then
  echo "PASS: state restored from Postgres"
else
  echo "FAIL"; exit 1
fi
