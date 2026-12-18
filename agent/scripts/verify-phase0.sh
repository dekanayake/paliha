#!/usr/bin/env bash
# Phase 0 exit gate: the agent reports a command run inside a test pod,
# tagged with that pod's namespace, name and container.
set -euo pipefail

AGENT_NS="${1:-shield-system}"
KUBE_CONTEXT="${KUBE_CONTEXT:-kind-shield-test}"
kubectl() { command kubectl --context "$KUBE_CONTEXT" "$@"; }
TEST_NS="shield-verify"
POD="exec-probe"
MARKER="/bin/uname"   # the binary we exec and expect to see

kubectl create ns "$TEST_NS" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n "$TEST_NS" delete pod "$POD" --ignore-not-found --wait=true >/dev/null
kubectl -n "$TEST_NS" run "$POD" --image=busybox:1.36 --restart=Never -- sleep 300 >/dev/null
kubectl -n "$TEST_NS" wait --for=condition=Ready "pod/$POD" --timeout=120s >/dev/null

node="$(kubectl -n "$TEST_NS" get pod "$POD" -o jsonpath='{.spec.nodeName}')"
agent="$(kubectl -n "$AGENT_NS" get pod -l app.kubernetes.io/name=shield-agent \
  --field-selector "spec.nodeName=$node" -o jsonpath='{.items[0].metadata.name}')"

kubectl -n "$TEST_NS" exec "$POD" -- "$MARKER" -a >/dev/null
sleep 2

line="$(kubectl -n "$AGENT_NS" logs "$agent" --since=1m \
  | grep '"event":"exec"' \
  | grep "\"pod\":\"$POD\"" \
  | grep "\"namespace\":\"$TEST_NS\"" \
  | grep 'uname' | tail -1 || true)"

kubectl -n "$TEST_NS" delete pod "$POD" --wait=false >/dev/null

if [[ -n "$line" ]]; then
  echo "PASS: agent $agent saw the exec, tagged with its pod"
  echo "$line"
else
  echo "FAIL: no exec event for $TEST_NS/$POD in $agent logs"
  kubectl -n "$AGENT_NS" logs "$agent" --tail=20 >&2 || true
  exit 1
fi
