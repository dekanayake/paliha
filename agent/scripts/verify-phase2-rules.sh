#!/usr/bin/env bash
# Phase 2 rules beyond exec, on the PyYAML demo (run verify-phase2.sh first so
# its profile has learned and is in block mode). Attacks that never start a
# program, all through CVE-2017-18342:
#   connect  python opens a socket to 1.1.1.1:80        -> refused
#   write    python opens /tmp/pwned for writing         -> refused
# Then, in watch mode, a program copied into the container after it started
# is reported as new-executable.
set -uo pipefail

KUBE_CONTEXT="${KUBE_CONTEXT:-kind-shield-test}"
kubectl() { command kubectl --context "$KUBE_CONTEXT" "$@"; }
NS=demo-pyyaml PROFILE=deployment-pyyaml-rce
HP=$(( (RANDOM % 20000) + 20000 )); AP=$(( HP + 1 ))
PFS=(); cleanup() { for p in "${PFS[@]}"; do kill "$p" 2>/dev/null; done; }; trap cleanup EXIT
kubectl -n shield-system port-forward svc/shield-hub "$HP:8080" >/dev/null 2>&1 & PFS+=($!)
kubectl -n "$NS" port-forward svc/pyyaml-rce "$AP:8080" >/dev/null 2>&1 & PFS+=($!)
sleep 4
HUB="http://127.0.0.1:$HP"; APP="http://127.0.0.1:$AP"
mode() { curl -sf -X POST -H 'Content-Type: application/json' -d "{\"mode\":\"$1\"}" "$HUB/api/v1/profiles/$NS/$PROFILE/mode" >/dev/null; }
yaml() { curl -s --max-time 10 -X POST --data-binary "$1" "$APP/"; }
seen() { # wait for a violation of kind $1 whose target contains $2
  for _ in $(seq 1 15); do
    curl -s "$HUB/api/v1/violations?limit=200" | python3 -I -c "
import json,sys
sys.exit(0 if any(v['namespace']=='$NS' and v.get('kind')=='$1' and '$2' in v['path'] for v in json.load(sys.stdin)) else 1)" && return 0
    sleep 2
  done; return 1; }

pass=0; fail=0
check() { if "$@"; then echo "   PASS"; pass=$((pass+1)); else echo "   FAIL"; fail=$((fail+1)); fi; }

mode block; sleep 5
echo ">> connect: socket to 1.1.1.1:80"
r=$(yaml '!!python/object/apply:socket.create_connection [["1.1.1.1", 80], 3]'); echo "   app: $r"
check bash -c "echo '$r' | grep -q 'Operation not permitted'" && seen connect 1.1.1.1:80 || { fail=$((fail+1)); echo "   no connect violation"; }

echo ">> write: open /tmp/pwned for writing"
r=$(yaml '!!python/object/apply:builtins.open ["/tmp/pwned", "w"]'); echo "   app: $r"
check bash -c "echo '$r' | grep -q 'Operation not permitted'" && seen write /tmp/pwned || { fail=$((fail+1)); echo "   no write violation"; }

echo ">> normal traffic still works"
check bash -c "curl -s '$APP/' | grep -q ok"

echo ">> new-executable (watch mode): copy python to /tmp and run it"
mode watch; sleep 5
pod=$(kubectl -n "$NS" get pod -l app=pyyaml-rce -o jsonpath='{.items[0].metadata.name}')
kubectl -n "$NS" exec "$pod" -- cp /usr/local/bin/python /tmp/py2 2>&1 | tail -1
kubectl -n "$NS" exec "$pod" -- /tmp/py2 -c 'print("ran")' 2>&1 | tail -1
check seen new-executable /tmp/py2
mode block

echo; echo "SUMMARY: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
