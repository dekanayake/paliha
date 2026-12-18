#!/usr/bin/env bash
# Two-cluster demo on one machine:
#   central  kind-shield-test   hub receives snapshots on NodePort 30443 (mTLS)
#   member   kind-shield-member (a second kind cluster, created if missing)
#            hub pushes its snapshot every 30s
# Both kind nodes sit on Docker's "kind" network, so the member reaches the
# central NodePort directly.
# Steps: certificates (scripts/mtls-certs.sh) -> secrets -> central hub
# upgrade -> member cluster -> member hub (+ a demo app).
# The member runs the hub only: in this lab both clusters share the Colima
# kernel, and the kind agent already hooks it.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
MEMBER_CLUSTER="${MEMBER_CLUSTER:-shield-member}"
CENTRAL_CTX="${CENTRAL_CTX:-kind-shield-test}" MEMBER_CTX="kind-$MEMBER_CLUSTER"
CENTRAL_NAME="${CENTRAL_CTX}" MEMBER_NAME="${MEMBER_CTX}"
NS=shield-system CERTS="$ROOT/.secrets/mtls"
KIND_NODE=shield-test-control-plane
kc() { kubectl --context "$CENTRAL_CTX" "$@"; }
km() { kubectl --context "$MEMBER_CTX" "$@"; }

KIND_IP=$(docker inspect "$KIND_NODE" --format '{{(index .NetworkSettings.Networks "kind").IPAddress}}')
echo ">> central node IP on the kind network: $KIND_IP"
mkdir -p "$ROOT/.secrets"; [[ -f "$ROOT/.secrets/.gitignore" ]] || echo '*' > "$ROOT/.secrets/.gitignore"
"$ROOT/deploy/scripts/mtls-certs.sh" "$CERTS" "DNS:shield-hub-central.$NS.svc,DNS:localhost,IP:$KIND_IP,IP:127.0.0.1" "$CENTRAL_NAME" "$MEMBER_NAME"

secret() { # ctx name crt key
  kubectl --context "$1" -n "$NS" create secret generic "$2" --from-file=ca.crt="$CERTS/ca.crt" \
    --from-file=tls.crt="$CERTS/$3" --from-file=tls.key="$CERTS/$4" --dry-run=client -o yaml | kubectl --context "$1" apply -f - >/dev/null
}

echo ">> central hub: receive on :8443 (NodePort 30443)"
secret "$CENTRAL_CTX" shield-central-server central.crt central.key
helm --kube-context "$CENTRAL_CTX" upgrade shield-hub "$ROOT/deploy/helm/shield-hub" -n "$NS" --reuse-values \
  --set clusterName="$CENTRAL_NAME" --set central.receive.enabled=true >/dev/null
kc -n "$NS" rollout status deploy/shield-hub --timeout=180s >/dev/null

echo ">> member cluster $MEMBER_CLUSTER"
if ! kind get clusters 2>/dev/null | grep -qx "$MEMBER_CLUSTER"; then
  kind create cluster --name "$MEMBER_CLUSTER" --wait 120s >/dev/null
fi
docker start "$MEMBER_CLUSTER-control-plane" >/dev/null   # no-op if running
kind load docker-image shield-hub:dev shield-local/cve-2017-18342:1 --name "$MEMBER_CLUSTER" >/dev/null

echo ">> member hub on $MEMBER_CTX"
km create ns "$NS" --dry-run=client -o yaml | km apply -f - >/dev/null
km apply --server-side -f "$ROOT/deploy/helm/shield-hub/crds/" >/dev/null
secret "$MEMBER_CTX" shield-central-client "$MEMBER_NAME.crt" "$MEMBER_NAME.key"
helm --kube-context "$MEMBER_CTX" upgrade --install shield-hub "$ROOT/deploy/helm/shield-hub" -n "$NS" \
  --set clusterName="$MEMBER_NAME" --set postgres.enabled=false --set image.tag=dev \
  --set central.push.url="https://$KIND_IP:30443" >/dev/null
km -n "$NS" rollout restart deploy/shield-hub >/dev/null   # pick up a rebuilt :dev image
km -n "$NS" rollout status deploy/shield-hub --timeout=180s >/dev/null
km create ns demo-pyyaml --dry-run=client -o yaml | km apply -f - >/dev/null
km -n demo-pyyaml apply -f "$ROOT/poc/tests/cases/CVE-2017-18342/k8s/" >/dev/null
echo ">> done; snapshots arrive every 30s"
