#!/usr/bin/env bash
# Phase 4 SSO gate: OIDC sign-in (demo Dex) and roles on the hub API.
# Turns SSO on (values-sso-demo.yaml), signs in through Dex's login form with
# curl, checks what each role may do, then turns SSO off again.
# Needs local ports 5556 and 8080 free (the demo issuer/redirect URLs).
set -uo pipefail
KUBE_CONTEXT="${KUBE_CONTEXT:-kind-shield-test}"
kubectl() { command kubectl --context "$KUBE_CONTEXT" "$@"; }
helm() { command helm --kube-context "$KUBE_CONTEXT" "$@"; }
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CHART="$ROOT/deploy/helm/shield-hub"
WORK="$(mktemp -d)"
PFS=""
restore() {
  for p in $PFS; do kill "$p" 2>/dev/null; done
  echo ">> turning SSO off again"
  # Explicit: helm upgrade without values reuses the previous ones.
  helm upgrade shield-hub "$CHART" -n shield-system --reuse-values --set sso.enabled=false --set dex.enabled=false >/dev/null
  kubectl -n shield-system rollout status deploy/shield-hub --timeout=120s >/dev/null
  rm -rf "$WORK"
}
trap restore EXIT
for port in 5556 8080; do
  if lsof -nP -iTCP:$port -sTCP:LISTEN >/dev/null 2>&1; then echo "port $port is busy; stop what uses it"; exit 1; fi
done

echo ">> SSO on with the demo Dex"
helm upgrade shield-hub "$CHART" -n shield-system --reuse-values -f "$CHART/values-sso-demo.yaml" >/dev/null || exit 1
kubectl -n shield-system rollout status deploy/shield-dex --timeout=180s >/dev/null || exit 1
kubectl -n shield-system rollout status deploy/shield-hub --timeout=120s >/dev/null || exit 1
kubectl -n shield-system port-forward svc/shield-dex 5556:5556 >/dev/null 2>&1 & PFS="$PFS $!"
kubectl -n shield-system port-forward svc/shield-hub 8080:8080 >/dev/null 2>&1 & PFS="$PFS $!"
sleep 4
HUB=http://localhost:8080

# login <email> <jar>: Hub /auth/login -> Dex login form -> POST credentials
# -> Dex redirects to the hub callback -> session cookie in the jar.
login() {
  local page action
  page=$(curl -s -L -c "$2" -b "$2" "$HUB/auth/login")
  action=$(printf '%s' "$page" | grep -o 'action="[^"]*"' | head -1 | sed 's/action="//; s/"$//; s/&amp;/\&/g')
  [[ -n "$action" ]] || { echo "   no login form"; return 1; }
  [[ "$action" == /* ]] || action="/dex/auth/local/$action"
  curl -s -L -c "$2" -b "$2" -o /dev/null --data-urlencode "login=$1" --data-urlencode "password=password" "http://localhost:5556$action"
}
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
mode() { code -b "$1" -X POST -H 'Content-Type: application/json' -d '{"mode":"block"}' "$HUB/api/v1/profiles/$2/mode"; }
pass=0; fail=0
check() { local want="$1" got="$2" what="$3"; if [[ "$got" == "$want" ]]; then echo "   PASS $what ($got)"; pass=$((pass+1)); else echo "   FAIL $what: got $got, want $want"; fail=$((fail+1)); fi; }

echo ">> signed out"
check 401 "$(code "$HUB/api/v1/summary")" "API needs sign-in"
check 302 "$(code "$HUB/")" "page redirects to /auth/login"
check 401 "$(code -X POST -d '{"node":"x"}' "$HUB/api/v1/observations")" "agent endpoint still needs the agent token"

for who in viewer app admin; do
  login "$who@example.com" "$WORK/$who.jar"
  echo ">> $who: $(curl -s -b "$WORK/$who.jar" "$HUB/api/v1/me")"
done
check 200 "$(code -b "$WORK/viewer.jar" "$HUB/api/v1/summary")" "viewer reads"
check 403 "$(mode "$WORK/viewer.jar" demo-pyyaml/deployment-pyyaml-rce)" "viewer cannot change a profile"
check 200 "$(mode "$WORK/app.jar" demo-pyyaml/deployment-pyyaml-rce)" "app team changes its own namespace"
check 403 "$(mode "$WORK/app.jar" demo-struts/deployment-struts-s2045)" "app team cannot change another namespace"
check 403 "$(code -b "$WORK/app.jar" -X POST "$HUB/api/v1/killswitch")" "app team cannot use the kill switch"
check 200 "$(code -b "$WORK/admin.jar" -X POST -H 'Content-Type: application/json' -d '{"capture":false}' "$HUB/api/v1/profiles/demo-struts/deployment-struts-s2045/capture")" "admin changes any profile"
check 401 "$(code -H 'Cookie: shield_session=forged.sig' "$HUB/api/v1/summary")" "forged session rejected"
forged=$(printf '{"u":{"email":"viewer@example.com","role":"admin"},"exp":9999999999}' | base64 | tr -d '=\n' | tr '/+' '_-').$(awk '$6=="shield_session"{print $7}' "$WORK/viewer.jar" | cut -d. -f2)
check 401 "$(code -H "Cookie: shield_session=$forged" -X POST "$HUB/api/v1/killswitch")" "viewer cookie rewritten to admin: signature fails"

age=$(curl -s -b "$WORK/admin.jar" "$HUB/api/v1/nodes" | python3 -I -c 'import json,sys,datetime as d
n=json.load(sys.stdin)[0]["agent"]["lastSeen"][:19]
print(int((d.datetime.now(d.timezone.utc).replace(tzinfo=None)-d.datetime.fromisoformat(n)).total_seconds()))')
[[ "${age:-999}" -lt 60 ]] && { echo "   PASS agents still report (last heartbeat ${age}s ago)"; pass=$((pass+1)); } || { echo "   FAIL agent heartbeat ${age}s old"; fail=$((fail+1)); }

echo; echo "SUMMARY: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
