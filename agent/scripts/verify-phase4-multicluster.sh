#!/usr/bin/env bash
# Phase 4 multi-cluster gate (after deploy/scripts/multicluster-demo.sh):
#   1. the central hub lists both clusters, both live
#   2. the member's pod count matches its API server
#   3. the member's hub log shows no push errors
#   4. a client certificate for one cluster cannot push as another (403),
#      and no certificate is refused at the TLS handshake
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CENTRAL_CTX="${CENTRAL_CTX:-kind-shield-test}" MEMBER_CTX="${MEMBER_CTX:-kind-shield-member}"
CERTS="$ROOT/.secrets/mtls"
pass=0; fail=0
ok() { echo "   PASS $1"; pass=$((pass+1)); }; bad() { echo "   FAIL $1"; fail=$((fail+1)); }
P=$(( (RANDOM % 20000) + 20000 ))
kubectl --context "$CENTRAL_CTX" -n shield-system port-forward svc/shield-hub "$P:8080" >/dev/null 2>&1 & PF=$!
trap 'kill $PF 2>/dev/null' EXIT
sleep 4

echo ">> waiting for both clusters (up to 90s)"
for _ in $(seq 1 18); do
  out=$(curl -s "http://127.0.0.1:$P/api/v1/clusters")
  n=$(printf '%s' "$out" | python3 -I -c 'import json,sys; print(sum(1 for c in json.load(sys.stdin) if not c["stale"]))' 2>/dev/null)
  [[ "${n:-0}" -ge 2 ]] && break
  sleep 5
done
printf '%s' "$out" | python3 -I -c '
import json, sys
for c in json.load(sys.stdin):
    s = c["summary"]
    print("   %-18s live=%s nodes=%d workloads=%d pods=%d executed=%d violations=%d" % (c["name"], not c["stale"], s["nodes"], s["workloads"], s["pods"], s["findings"]["executed"], c["violations"]))'
[[ "${n:-0}" -ge 2 ]] && ok "two live clusters" || bad "expected 2 live clusters, got ${n:-0}"

want=$(kubectl --context "$MEMBER_CTX" get pods -A --no-headers | wc -l | tr -d ' ')
got=$(printf '%s' "$out" | MEMBER="$MEMBER_CTX" python3 -I -c 'import json,os,sys; print(next(c["summary"]["pods"] for c in json.load(sys.stdin) if c["name"]==os.environ["MEMBER"]))' 2>/dev/null)
[[ "$got" == "$want" ]] && ok "member pod count $got matches its API server" || bad "member pods: central says ${got:-?}, API says $want"

errs=$(kubectl --context "$MEMBER_CTX" -n shield-system logs deploy/shield-hub --since=2m | grep -c "push snapshot to central hub" || true)
[[ "$errs" -eq 0 ]] && ok "member pushes without errors" || bad "$errs push errors in the member log"

echo ">> spoofing checks against the central listener"
KIND_IP=$(docker inspect shield-test-control-plane --format '{{(index .NetworkSettings.Networks "kind").IPAddress}}')
C=$(( P + 1 ))
kubectl --context "$CENTRAL_CTX" -n shield-system port-forward svc/shield-hub-central "$C:8443" >/dev/null 2>&1 & PF2=$!
sleep 3
code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$CERTS/ca.crt" --cert "$CERTS/$MEMBER_CTX.crt" --key "$CERTS/$MEMBER_CTX.key" \
  --resolve "localhost:$C:127.0.0.1" -X POST -d '{}' "https://localhost:$C/central/v1/clusters/$CENTRAL_CTX/snapshot")
[[ "$code" == 403 ]] && ok "member certificate cannot push as $CENTRAL_CTX (403)" || bad "cross-cluster push returned $code"
code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$CERTS/ca.crt" -X POST -d '{}' "https://localhost:$C/central/v1/clusters/$MEMBER_CTX/snapshot")
[[ "$code" == 000 ]] && ok "no client certificate: refused at TLS handshake" || bad "no-certificate push returned $code"
kill $PF2 2>/dev/null

echo; echo "SUMMARY: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
