#!/usr/bin/env bash
# Phase 2 exit gate: with each demo workload's BehaviorProfile in block mode,
# the real exploit is stopped in the kernel and normal traffic still works.
#   Struts CVE-2017-5638, Shellshock CVE-2014-6271, PyYAML CVE-2017-18342
set -uo pipefail

KUBE_CONTEXT="${KUBE_CONTEXT:-kind-shield-test}"
kubectl() { command kubectl --context "$KUBE_CONTEXT" "$@"; }
POC="$(cd "$(dirname "$0")/../../poc" && pwd)"
HP=$(( (RANDOM % 20000) + 20000 ))
PFS=()
cleanup() { for p in "${PFS[@]}"; do kill "$p" 2>/dev/null; done; }
trap cleanup EXIT

kubectl -n shield-system port-forward svc/shield-hub "$HP:8080" >/dev/null 2>&1 & PFS+=($!)
HUB="http://127.0.0.1:$HP"
for _ in $(seq 1 20); do curl -sf "$HUB/healthz" >/dev/null && break; sleep 1; done

set_mode() { curl -sf -X POST -H 'Content-Type: application/json' -d "{\"mode\":\"$3\"}" "$HUB/api/v1/profiles/$1/$2/mode" >/dev/null; }
profile_json() { curl -s "$HUB/api/v1/profiles" | python3 -I -c "
import json,sys
for p in json.load(sys.stdin):
    if p['namespace']=='$1': print(json.dumps(p)); break"; }

# case dir | namespace | deployment | service | port | harm regex
CASES=(
  "CVE-2017-5638|demo-struts|struts-s2045|struts-s2045|8080|uid="
  "CVE-2014-6271|demo-shellshock|shellshock|shellshock|80|root:x:0:0"
  "CVE-2017-18342|demo-pyyaml|pyyaml-rce|pyyaml-rce|8080|uid="
)

pass=0; fail=0
for c in "${CASES[@]}"; do
  IFS='|' read -r cve ns deploy svc port harm <<<"$c"
  dir="$POC/tests/cases/$cve"
  benign_ok=$(grep -E '^BENIGN_OK_REGEX=' "$dir/case.env" | cut -d= -f2- | tr -d "'\"")
  profile="deployment-$deploy"
  echo "############ $cve ($ns) ############"

  for _ in $(seq 1 30); do [[ -n "$(profile_json "$ns")" ]] && break; sleep 2; done
  set_mode "$ns" "$profile" learn || { echo "!! no profile $ns/$profile"; fail=$((fail+1)); continue; }

  echo ">> learning: restart pods so startup programs are seen, then normal traffic"
  kubectl -n "$ns" rollout restart "deploy/$deploy" >/dev/null
  kubectl -n "$ns" rollout status "deploy/$deploy" --timeout=240s >/dev/null
  lp=$(( (RANDOM % 20000) + 40000 ))
  kubectl -n "$ns" port-forward "svc/$svc" "$lp:$port" >/dev/null 2>&1 & PFS+=($!)
  sleep 4
  base="http://127.0.0.1:$lp"
  for _ in 1 2 3; do bash "$dir/attack/benign.sh" "$base" >/dev/null; done
  sleep 30   # agent flush (15s) + hub profile refresh (10s)
  echo "   learned: $(profile_json "$ns" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["exec"])')"

  echo ">> block"
  set_mode "$ns" "$profile" block
  sleep 8    # agent applies profiles every 3s

  b=$(bash "$dir/attack/benign.sh" "$base")
  x=$(bash "$dir/attack/exploit.sh" "$base")
  denied=0   # the agent forwards violations every 15s
  for _ in $(seq 1 15); do
    denied=$(curl -s "$HUB/api/v1/violations?limit=200" | python3 -I -c "
import json,sys
print(sum(1 for v in json.load(sys.stdin) if v['namespace']=='$ns' and v['action']=='denied'))")
    [[ "$denied" -ge 1 ]] && break; sleep 2
  done

  ok_benign=false; echo "$b" | grep -qE "$benign_ok" && ok_benign=true
  blocked=true;    echo "$x" | grep -qE "$harm" && blocked=false
  echo "   benign works:     $ok_benign   ($(echo "$b" | head -c 60))"
  echo "   exploit blocked:  $blocked   (response: $(echo "$x" | tr '\n' ' ' | head -c 80))"
  echo "   kernel denials:   $denied"
  if $ok_benign && $blocked && [[ "$denied" -ge 1 ]]; then echo "   PASS"; pass=$((pass+1)); else echo "   FAIL"; fail=$((fail+1)); fi
done

echo; echo "SUMMARY: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
