#!/usr/bin/env bash
# PHASE B (INDEPENDENT): verify the eBPF shield averts the attack.
# Standalone from verify_attack.sh: own namespace, own deploy, own teardown;
# uses only the case's static files (case.env, k8s/, attack/).
#
#   1. deploy the case into ns guard-<case>; the hub creates a learning
#      BehaviorProfile for it
#   2. learn: send benign traffic, wait for the profile to pick it up
#   3. switch the profile to block
#   4. benign must still match BENIGN_OK_REGEX           (no false positive)
#   5. fire attack/exploit.sh; PASS needs
#        - a kernel "denied" violation for this namespace in the hub, after
#          the exploit (and of EXPECT_VIOLATION_KIND / _PATH when set)
#        - the response no longer matching EXPLOIT_OK_REGEX (when set)
#
# Exit: 0 averted, 2 not averted / broken, 4 not covered: ORACLE=crash cases
# (memory corruption). Behaviour lockdown stops what an attacker does after
# taking over a process (programs, connections, writes), not the crash.
#
# Env: KUBE_CONTEXT (default kind-shield-test), LEARN_SECONDS (default 45),
#      KEEP=1 to leave the namespace for inspection.
set -uo pipefail
CASE_DIR="$(cd "${1:?usage: verify_guard.sh <case-dir>}" && pwd)"
source "${CASE_DIR}/case.env"
KUBE_CONTEXT="${KUBE_CONTEXT:-kind-shield-test}"
LEARN_SECONDS="${LEARN_SECONDS:-45}"
kubectl() { command kubectl --context "$KUBE_CONTEXT" "$@"; }
NS="guard-$(printf '%s' "$CASE" | tr '[:upper:]_' '[:lower:]-' | cut -c1-50)"
HP=$(( (RANDOM % 20000) + 20000 )); AP=$(( HP + 1 ))
PFS=()
cleanup() {
  for p in "${PFS[@]}"; do kill "$p" 2>/dev/null; done
  [[ "${KEEP:-0}" == 1 ]] || kubectl delete ns "$NS" --wait=false >/dev/null 2>&1
}
trap cleanup EXIT

echo "############ GUARD TEST (PHASE B, eBPF shield): ${CASE} ############"
kubectl delete ns "$NS" --wait=true --timeout=90s >/dev/null 2>&1 || true
kubectl create ns "$NS" >/dev/null
kubectl -n "$NS" apply -f "${CASE_DIR}/k8s/" >/dev/null
if ! kubectl -n "$NS" rollout status deploy --timeout=180s >/dev/null; then
  echo "!! rollout failed"; kubectl -n "$NS" get pods; exit 2
fi
DEPLOY=$(kubectl -n "$NS" get deploy -o jsonpath='{.items[0].metadata.name}')
SVC=$(kubectl -n "$NS" get svc -o jsonpath='{.items[0].metadata.name}')
kubectl -n shield-system port-forward svc/shield-hub "$HP:8080" >/dev/null 2>&1 & PFS+=($!)
kubectl -n "$NS" port-forward "svc/$SVC" "$AP:$PORT" >/dev/null 2>&1 & PFS+=($!)
sleep 4
HUB="http://127.0.0.1:$HP"; BASE="http://127.0.0.1:$AP"
PROFILE="deployment-$DEPLOY"

echo ">> waiting for the hub to create BehaviorProfile $NS/$PROFILE"
for _ in $(seq 1 30); do
  kubectl -n "$NS" get behaviorprofile "$PROFILE" >/dev/null 2>&1 && break
  sleep 2
done
kubectl -n "$NS" get behaviorprofile "$PROFILE" >/dev/null 2>&1 || { echo "!! no profile"; exit 2; }

echo ">> learning for ${LEARN_SECONDS}s with benign traffic"
end=$(( $(date +%s) + LEARN_SECONDS ))
while (( $(date +%s) < end )); do bash "${CASE_DIR}/attack/benign.sh" "$BASE" >/dev/null 2>&1; sleep 5; done
echo "   learned programs: $(kubectl -n "$NS" get behaviorprofile "$PROFILE" -o jsonpath='{.spec.exec}')"

curl -sf -X POST -H 'Content-Type: application/json' -d '{"mode":"block","force":true}' \
  "$HUB/api/v1/profiles/$NS/$PROFILE/mode" >/dev/null || { echo "!! could not switch to block"; exit 2; }
echo ">> profile in block mode"; sleep 6

B=$(bash "${CASE_DIR}/attack/benign.sh" "$BASE")
benign_ok=false; echo "$B" | grep -qE "$BENIGN_OK_REGEX" && benign_ok=true
echo "   benign: $B"

ORACLE="${ORACLE:-http}"
since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
restarts() { kubectl -n "$NS" get pods -o jsonpath='{range .items[*]}{.status.containerStatuses[0].restartCount}{"\n"}{end}' | awk '{s+=$1} END{print s+0}'; }
R0=$(restarts)
X=$(bash "${CASE_DIR}/attack/exploit.sh" "$BASE" 2>&1)
echo "   exploit response (first 160 chars): $(printf '%s' "${X:0:160}" | tr '\n' ' ')"

denied=""
for _ in $(seq 1 15); do  # agents flush every 15s
  denied=$(curl -s "$HUB/api/v1/violations?limit=500" | NS="$NS" SINCE="$since" KIND="${EXPECT_VIOLATION_KIND:-}" WANT="${EXPECT_VIOLATION_PATH:-}" python3 -I -c '
import json, os, sys
for v in json.load(sys.stdin):
    if v["namespace"] != os.environ["NS"] or v["action"] != "denied" or v["time"][:19] < os.environ["SINCE"][:19]:
        continue
    if os.environ["KIND"] and v.get("kind") != os.environ["KIND"]: continue
    if os.environ["WANT"] and os.environ["WANT"] not in v["path"]: continue
    print(v.get("kind","exec"), v["path"], "by", v["comm"]); break')
  [[ -n "$denied" ]] && break
  sleep 2
done

harm=false
if [[ "$ORACLE" == crash ]]; then
  for _ in $(seq 1 15); do (( $(restarts) > R0 )) && { harm=true; break; }; sleep 2; done
elif [[ -n "${EXPLOIT_OK_REGEX:-}" ]]; then
  echo "$X" | grep -qE "$EXPLOIT_OK_REGEX" && harm=true
fi

echo; echo "===== VERDICT ====="
echo "   benign still works:          $benign_ok   [need true]"
echo "   kernel denied the attack:    ${denied:-no}"
echo "   attack consequence visible:  $harm   [need false]"
if [[ "$ORACLE" == crash ]]; then
  # The crashed container must come back under block mode: its startup
  # (entrypoint, runtime hooks) is part of the learned profile.
  back=false
  kubectl -n "$NS" rollout status deploy --timeout=120s >/dev/null 2>&1 && back=true
  echo "   restarted cleanly in block:  $back   [need true]"
  [[ -n "$denied" ]] && echo "   (denied during the crash: $denied; e.g. a core dump write, which block mode refuses)"
  if [[ $back != true ]]; then
    echo "!! FAIL: the container did not come back under block mode"; exit 2
  fi
  echo ">> NOT COVERED: memory-corruption crash (oracle=crash). Behaviour lockdown"
  echo "   blocks what runs after a takeover, not the corruption itself."
  exit 4
fi
if $benign_ok && [[ -n "$denied" ]] && ! $harm; then
  echo ">> PASS: attack averted by the kernel, benign traffic unaffected."; exit 0
fi
echo "!! FAIL"; exit 2
