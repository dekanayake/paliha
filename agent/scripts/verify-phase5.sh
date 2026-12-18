#!/usr/bin/env bash
# Batch 5 exit gate: decoy files and quarantine, on a throwaway copy of the
# PyYAML demo (CVE-2017-18342: POSTed YAML runs Python, no exec needed).
#   1. a decoy file opened through the exploit -> decoy-opened violation
#      (in learn mode) and a ShieldDecoyOpened Event; a normal file -> none
#   2. quarantine: the pod leaves its ReplicaSet (a replacement starts),
#      the kernel refuses its exec and connect
#   3. freeze: the pod stops answering; release: it answers again
#   4. autoQuarantine: opening the decoy quarantines the replacement pod
set -uo pipefail
KUBE_CONTEXT="${KUBE_CONTEXT:-kind-shield-test}"
kubectl() { command kubectl --context "$KUBE_CONTEXT" "$@"; }
NS=shield-p5 APP=decoy-app PROFILE=deployment-decoy-app DECOY=/root/.aws/credentials
HP=$(( (RANDOM % 20000) + 20000 ))
PFS=""
cleanup() { for p in $PFS; do kill "$p" 2>/dev/null; done; kubectl delete ns "$NS" --wait=false >/dev/null 2>&1; }
trap cleanup EXIT
pass=0; fail=0
ok() { echo "   PASS: $1"; pass=$((pass+1)); }; bad() { echo "   FAIL: $1"; fail=$((fail+1)); }
# fwd <target> sets PORT to a local port forwarded to <target>:8080
fwd() { PORT=$(( (RANDOM % 20000) + 20000 )); kubectl -n "$NS" port-forward "$1" "$PORT:8080" >/dev/null 2>&1 & PFS="$PFS $!"; sleep 3; }
yaml() { curl -s --max-time "${2:-10}" -X POST --data-binary "$1" "http://127.0.0.1:$PORT/"; }
post() { curl -sf -X POST -H 'Content-Type: application/json' -d "$2" "$HUB$1"; }
decoy_hits() { # decoy-opened violations for pod $1 and path $2
  curl -s "$HUB/api/v1/violations" | P="$1" F="$2" python3 -I -c '
import json, os, sys
print(sum(1 for v in json.load(sys.stdin) if v["action"] == "decoy-opened" and v["pod"] == os.environ["P"] and v["path"] == os.environ["F"]))'
}
app_pod() { kubectl -n "$NS" get pods -l app="$APP" --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}' 2>/dev/null; }

kubectl -n shield-system port-forward svc/shield-hub "$HP:8080" >/dev/null 2>&1 & PFS="$PFS $!"
HUB="http://127.0.0.1:$HP"

echo ">> setup: $NS/$APP with a fake AWS credentials file at $DECOY"
kubectl delete ns "$NS" --wait=true >/dev/null 2>&1
kubectl create ns "$NS" >/dev/null
kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Secret
metadata: {name: fake-aws, namespace: $NS}
stringData:
  credentials: |
    [default]
    aws_access_key_id = AKIAIOSFODNN7EXAMPLE
    aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: $APP, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: $APP}}
  template:
    metadata: {labels: {app: $APP}}
    spec:
      containers:
        - name: svc
          image: shield-local/cve-2017-18342:1
          imagePullPolicy: IfNotPresent
          ports: [{containerPort: 8080}]
          readinessProbe: {httpGet: {path: /, port: 8080}, periodSeconds: 3}
          volumeMounts: [{name: aws, mountPath: $DECOY, subPath: credentials, readOnly: true}]
      volumes: [{name: aws, secret: {secretName: fake-aws}}]
---
apiVersion: v1
kind: Service
metadata: {name: $APP, namespace: $NS}
spec: {selector: {app: $APP}, ports: [{port: 8080}]}
EOF
kubectl -n "$NS" rollout status deploy/"$APP" --timeout=120s >/dev/null || { bad "app did not start"; exit 1; }
for _ in $(seq 1 30); do kubectl -n "$NS" get bp "$PROFILE" >/dev/null 2>&1 && break; sleep 2; done
POD1=$(app_pod)
echo "   pod: $POD1, profile mode: $(kubectl -n "$NS" get bp "$PROFILE" -o jsonpath='{.spec.mode}')"

echo ">> 1. decoy opened through the exploit (learn mode)"
post "/api/v1/profiles/$NS/$PROFILE/decoys" "{\"decoys\":[\"$DECOY\"],\"autoQuarantine\":false}" >/dev/null || bad "set decoys"
sleep 8   # the agent applies profiles every 3s
fwd "pod/$POD1"
yaml '!!python/object/apply:builtins.open ["/etc/hostname"]' >/dev/null
out=$(yaml "!!python/object/apply:builtins.open [\"$DECOY\"]")
echo "   exploit response: ${out:0:100}"
n=0; for _ in $(seq 1 15); do n=$(decoy_hits "$POD1" "$DECOY"); [[ "$n" -gt 0 ]] && break; sleep 2; done
[[ "$n" -gt 0 ]] && ok "decoy-opened violation for $DECOY" || bad "no decoy-opened violation"
[[ "$(decoy_hits "$POD1" /etc/hostname)" == 0 ]] && ok "normal file not reported" || bad "/etc/hostname reported as decoy"
ev=$(kubectl -n "$NS" get events --field-selector reason=ShieldDecoyOpened -o jsonpath='{.items[0].message}' 2>/dev/null)
for _ in $(seq 1 5); do [[ -n "$ev" ]] && break; sleep 2; ev=$(kubectl -n "$NS" get events --field-selector reason=ShieldDecoyOpened -o jsonpath='{.items[0].message}' 2>/dev/null); done
[[ -n "$ev" ]] && ok "Event: $ev" || bad "no ShieldDecoyOpened Event"

echo ">> 2. quarantine $POD1"
post "/api/v1/pods/$NS/$POD1/quarantine" '{"reason":"verify-phase5"}' >/dev/null || bad "quarantine API"
owners=x; for _ in $(seq 1 15); do owners=$(kubectl -n "$NS" get pod "$POD1" -o jsonpath='{.metadata.ownerReferences}'); [[ -z "$owners" ]] && break; sleep 2; done
labels=$(kubectl -n "$NS" get pod "$POD1" -o jsonpath='{.metadata.labels}')
[[ -z "$owners" && "$labels" == '{"shield.local/quarantine":"true"}' ]] && ok "released by its ReplicaSet, labels $labels" || bad "owners=$owners labels=$labels"
POD2=""; for _ in $(seq 1 30); do POD2=$(app_pod); [[ -n "$POD2" && "$POD2" != "$POD1" ]] && break; sleep 2; done
[[ -n "$POD2" && "$POD2" != "$POD1" ]] && ok "replacement pod $POD2 running" || bad "no replacement pod"
sleep 6   # agent sync
if kubectl -n "$NS" exec "$POD1" -- ls / >/dev/null 2>&1; then bad "exec allowed in quarantine"; else ok "exec refused"; fi
out=$(yaml '!!python/object/apply:socket.create_connection [["10.96.0.1", 443], 3]')
echo "   connect attempt: ${out:0:80}"
[[ "$out" == *"Operation not permitted"* ]] && ok "connect refused" || bad "connect not refused"
q=$(curl -s "$HUB/api/v1/quarantined" | P="$POD1" python3 -I -c 'import json,os,sys; print([q["reason"] for q in json.load(sys.stdin) if q["pod"]==os.environ["P"]])')
[[ "$q" == "['verify-phase5']" ]] && ok "listed in /api/v1/quarantined" || bad "quarantined list: $q"

echo ">> 3. freeze, then release"
post "/api/v1/pods/$NS/$POD1/quarantine" '{"freeze":true,"reason":"verify-phase5"}' >/dev/null || bad "freeze API"
frozen=no; for _ in $(seq 1 10); do sleep 2; curl -s --max-time 3 "http://127.0.0.1:$PORT/" >/dev/null || { frozen=yes; break; }; done
[[ "$frozen" == yes ]] && ok "frozen pod does not answer" || bad "pod still answers"
post "/api/v1/pods/$NS/$POD1/release" '{}' >/dev/null || bad "release API"
back=no; for _ in $(seq 1 10); do sleep 2; [[ "$(curl -s --max-time 3 "http://127.0.0.1:$PORT/")" == ok ]] && { back=yes; break; }; done
[[ "$back" == yes ]] && ok "released pod answers again" || bad "pod still frozen"
sleep 4
kubectl -n "$NS" exec "$POD1" -- ls / >/dev/null 2>&1 && ok "exec allowed after release" || bad "exec still refused after release"

echo ">> 4. autoQuarantine on $POD2"
post "/api/v1/profiles/$NS/$PROFILE/decoys" "{\"decoys\":[\"$DECOY\"],\"autoQuarantine\":true}" >/dev/null || bad "set autoQuarantine"
sleep 5
fwd "pod/$POD2"
yaml "!!python/object/apply:builtins.open [\"$DECOY\"]" >/dev/null
ql=""; for _ in $(seq 1 20); do ql=$(kubectl -n "$NS" get pod "$POD2" -o jsonpath='{.metadata.labels.shield\.local/quarantine}'); [[ "$ql" == true ]] && break; sleep 2; done
[[ "$ql" == true ]] && ok "$POD2 quarantined automatically ($(kubectl -n "$NS" get pod "$POD2" -o jsonpath='{.metadata.annotations.shield\.local/quarantine-reason}'))" || bad "not auto-quarantined"

echo "SUMMARY: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
