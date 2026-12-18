#!/usr/bin/env bash
# Phase 3 exit gate: attack recorder -> test case -> guard verified.
# On the PyYAML demo (CVE-2017-18342; run verify-phase2.sh first so its
# profile is in block mode):
#   1. capture on; a normal request carrying secrets, then the exploit
#   2. the hub has an AttackRecord whose trigger request is the exploit
#   3. the secrets (Authorization header, token= query) are redacted
#   4. the generated test case downloads with the expected files
#   5. that test case passes poc/tests/harness/verify_guard.sh on its own
set -uo pipefail
KUBE_CONTEXT="${KUBE_CONTEXT:-kind-shield-test}"
kubectl() { command kubectl --context "$KUBE_CONTEXT" "$@"; }
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
NS=demo-pyyaml PROFILE=deployment-pyyaml-rce
WORK="$(mktemp -d)"
HP=$(( (RANDOM % 20000) + 20000 )); AP=$(( HP + 1 ))
PFS=(); cleanup() { for p in "${PFS[@]}"; do kill "$p" 2>/dev/null; done; rm -rf "$WORK"; }; trap cleanup EXIT
kubectl -n shield-system port-forward svc/shield-hub "$HP:8080" >/dev/null 2>&1 & PFS+=($!)
kubectl -n "$NS" port-forward svc/pyyaml-rce "$AP:8080" >/dev/null 2>&1 & PFS+=($!)
sleep 4
HUB="http://127.0.0.1:$HP"; APP="http://127.0.0.1:$AP"
post() { curl -sf -X POST -H 'Content-Type: application/json' -d "$2" "$HUB$1" >/dev/null; }
pass=0; fail=0
ok() { echo "   PASS"; pass=$((pass+1)); }; bad() { echo "   FAIL: $1"; fail=$((fail+1)); }

echo ">> capture on, block mode"
post "/api/v1/profiles/$NS/$PROFILE/capture" '{"capture":true}' && post "/api/v1/profiles/$NS/$PROFILE/mode" '{"mode":"block"}' && ok || bad "hub API"
sleep 8   # agent applies profiles every 3s
# The agent attaches at most one record per pod per minute (recordEvery);
# verify-phase2.sh fires the same exploit just before this script.
sleep 55
since=$(date -u +%Y-%m-%dT%H:%M:%SZ)

echo ">> normal request with secrets, then the exploit"
curl -s -o /dev/null -X POST -H 'Authorization: Bearer supersecret-xyz' --data-binary 'greeting: hello' "$APP/parse?token=abc123&lang=en"
sleep 1
bash "$ROOT/poc/tests/cases/CVE-2017-18342/attack/exploit.sh" "$APP" >/dev/null

echo ">> AttackRecord created, trigger = the exploit request"
name=""
for _ in $(seq 1 20); do
  name=$(curl -s "$HUB/api/v1/attacks" | SINCE="$since" python3 -I -c '
import json, os, sys
for a in json.load(sys.stdin):
    if a["namespace"] == "demo-pyyaml" and a["created"][:19] >= os.environ["SINCE"][:19]:
        print(a["name"]); break')
  [[ -n "$name" ]] && break
  sleep 3
done
echo "   record: ${name:-none}"
[[ -n "$name" ]] || { bad "no AttackRecord"; echo "SUMMARY: $pass passed, $fail failed"; exit 1; }
curl -s "$HUB/api/v1/attacks/$NS/$name" > "$WORK/record.json"
python3 -I - "$WORK/record.json" <<'PY' && ok || bad "trigger is not the exploit"
import json, sys
a = json.load(open(sys.argv[1]))["spec"]
t = a["requests"][a["trigger"]]
print("   trigger:", t["text"].splitlines()[0], "| events:", len(a["events"]), "| requests:", len(a["requests"]))
print("   violation:", a["violation"]["action"], a["violation"]["kind"], a["violation"]["path"], "by", a["violation"]["comm"])
sys.exit(0 if "subprocess.check_output" in t["text"] else 1)
PY
kubectl -n "$NS" get attackrecords "$name" >/dev/null && echo "   kubectl get attackrecords: found"

echo ">> secrets redacted on the node"
python3 -I - "$WORK/record.json" <<'PY' && ok || bad "secret visible or not redacted"
import json, sys
reqs = [r.get("text", "") for r in json.load(open(sys.argv[1]))["spec"]["requests"]]
blob = "\n".join(reqs)
sent = [r for r in reqs if "lang=en" in r]
leak = "supersecret-xyz" in blob or "abc123" in blob
okr = bool(sent) and "Authorization: [REDACTED]" in sent[0] and "token=[REDACTED]&lang=en" in sent[0]
print("   request with secrets:", sent[0].splitlines()[0] if sent else "not captured", "| leaked:", leak)
sys.exit(0 if okr and not leak else 1)
PY

echo ">> test case download"
curl -sf -o "$WORK/case.zip" "$HUB/api/v1/attacks/$NS/$name/testcase" && (cd "$WORK" && unzip -q case.zip)
CASE_DIR="$WORK/$name"
missing=""
for f in case.env README.md attack/exploit.sh attack/benign.sh attack/replay.py k8s/deployment.yaml k8s/service.yaml; do [[ -f "$CASE_DIR/$f" ]] || missing+=" $f"; done
[[ -z "$missing" ]] && ok || bad "missing:$missing"

echo ">> generated test case through verify_guard.sh (own namespace, learn, block, replay)"
out=$(KUBE_CONTEXT="$KUBE_CONTEXT" LEARN_SECONDS=40 bash "$ROOT/poc/tests/harness/verify_guard.sh" "$CASE_DIR" 2>&1); code=$?
echo "$out" | grep -E "benign:|kernel denied|consequence|PASS|FAIL|NOT COVERED" | sed 's/^/   /'
[[ $code -eq 0 ]] && ok || bad "verify_guard exit $code"

post "/api/v1/profiles/$NS/$PROFILE/capture" '{"capture":false}'
echo; echo "SUMMARY: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
