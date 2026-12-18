#!/usr/bin/env bash
# Deploy Paliha (hub + agents) from your laptop. CI only builds; this deploys.
#
#   deploy/scripts/deploy.sh [--target gcp|kind] [--images local|ghcr] [--tag TAG]
#
#   --target gcp   the Terraform GCP cluster (deploy/terraform/gcp, k3s)   [default]
#   --target kind  the local kind cluster ($KIND_CLUSTER, default shield-test)
#   --images local build here (docker) and copy to the nodes (SSH / kind load) [default]
#   --images ghcr  use the images CI pushed to ghcr.io/$GHCR_OWNER (nodes pull them)
#   --tag TAG      ghcr tag: main (default) or sha-<short commit>
#
# AI reviewer + triage: on when ANTHROPIC_API_KEY is set in your shell. The key
# goes into a Secret through stdin, never on a command line. TRIAGE_AUTO=true
# turns on automatic triage.
set -euo pipefail
cd "$(dirname "$0")/../.."

TARGET=gcp IMAGES=local TAG=main
GHCR_OWNER=${GHCR_OWNER:-dekanayake}
NAMESPACE=${NAMESPACE:-shield-system}
TRIAGE_AUTO=${TRIAGE_AUTO:-false}
KIND_CLUSTER=${KIND_CLUSTER:-shield-test}

usage() { sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
while [ $# -gt 0 ]; do
  case $1 in
    --target) TARGET=${2:?}; shift 2 ;;
    --images) IMAGES=${2:?}; shift 2 ;;
    --tag)    TAG=${2:?}; shift 2 ;;
    -h|--help) usage ;;
    *) echo "unknown option: $1" >&2; usage 1 ;;
  esac
done

case $TARGET in
  gcp)
    KC=$HOME/.kube/shield-gcp.yaml CTX=shield-gcp
    [ -f "$KC" ] || { echo "no $KC: run 'make gcp-up' (or 'make gcp-kubeconfig')" >&2; exit 1; }
    K=(kubectl --kubeconfig "$KC" --context "$CTX")
    H=(helm --kubeconfig "$KC" --kube-context "$CTX")
    AGENT_VALUES=(-f deploy/helm/shield-agent/values-k3s.yaml) ;;
  kind)
    CTX=kind-$KIND_CLUSTER
    K=(kubectl --context "$CTX")
    H=(helm --kube-context "$CTX")
    AGENT_VALUES=() ;;
  *) echo "--target must be gcp or kind" >&2; exit 1 ;;
esac

"${K[@]}" get nodes >/dev/null || { echo "cluster $CTX not reachable" >&2; exit 1; }

# --- images
case $IMAGES in
  local)
    echo ">> building images"
    docker build -t shield-agent:dev agent
    docker build -t shield-hub:dev hub
    echo ">> copying images to the nodes"
    if [ "$TARGET" = gcp ]; then
      deploy/terraform/gcp/load-images.sh shield-agent:dev shield-hub:dev
    else
      kind load docker-image shield-agent:dev shield-hub:dev --name "$KIND_CLUSTER"
    fi
    IMG_HUB=(--set image.repository=shield-hub --set image.tag=dev --set image.pullPolicy=IfNotPresent)
    IMG_AGENT=(--set image.repository=shield-agent --set image.tag=dev --set image.pullPolicy=IfNotPresent)
    RESTART=1 ;; # same tag "dev" every time: restart to pick up the new build
  ghcr)
    R=ghcr.io/$GHCR_OWNER
    echo ">> checking $R/shield-hub:$TAG and $R/shield-agent:$TAG exist"
    for i in shield-hub shield-agent; do
      docker manifest inspect "$R/$i:$TAG" >/dev/null 2>&1 || {
        echo "$R/$i:$TAG not found (or the package is private). Has the CI build on main finished?" >&2; exit 1; }
    done
    # "main" moves with every push, so always pull it; sha- tags never change
    PP=IfNotPresent; [ "$TAG" = main ] && PP=Always
    IMG_HUB=(--set image.repository="$R/shield-hub" --set image.tag="$TAG" --set image.pullPolicy=$PP)
    IMG_AGENT=(--set image.repository="$R/shield-agent" --set image.tag="$TAG" --set image.pullPolicy=$PP)
    RESTART=$([ "$TAG" = main ] && echo 1 || echo 0) ;;
  *) echo "--images must be local or ghcr" >&2; exit 1 ;;
esac

# --- CRDs (helm never upgrades them), namespace, AI key
echo ">> CRDs and namespace"
"${K[@]}" apply --server-side -f deploy/helm/shield-hub/crds/
"${K[@]}" create namespace "$NAMESPACE" --dry-run=client -o yaml | "${K[@]}" apply -f -

AI=()
if [ -n "${ANTHROPIC_API_KEY:-}" ]; then
  printf '%s' "$ANTHROPIC_API_KEY" | "${K[@]}" -n "$NAMESPACE" create secret generic shield-hub-anthropic \
    --from-file=apiKey=/dev/stdin --dry-run=client -o yaml | "${K[@]}" apply -f - >/dev/null
  AI=(--set reviewer.enabled=true --set triage.auto="$TRIAGE_AUTO")
  echo ">> AI reviewer and triage on (auto triage: $TRIAGE_AUTO)"
else
  echo ">> ANTHROPIC_API_KEY not set: AI reviewer and triage stay off"
fi

# --- hub first (agents post to it), then agents
echo ">> hub and agents"
"${H[@]}" upgrade --install shield-hub deploy/helm/shield-hub -n "$NAMESPACE" "${IMG_HUB[@]}" ${AI[@]+"${AI[@]}"}
"${H[@]}" upgrade --install shield-agent deploy/helm/shield-agent -n "$NAMESPACE" "${IMG_AGENT[@]}" ${AGENT_VALUES[@]+"${AGENT_VALUES[@]}"}
if [ "$RESTART" = 1 ]; then
  "${K[@]}" -n "$NAMESPACE" rollout restart deploy/shield-hub ds/shield-agent
fi
"${K[@]}" -n "$NAMESPACE" rollout status deploy/shield-hub --timeout=180s
"${K[@]}" -n "$NAMESPACE" rollout status ds/shield-agent --timeout=180s

if [ "$IMAGES" = ghcr ]; then echo ">> deployed to $CTX (ghcr.io/$GHCR_OWNER, tag $TAG)"
else echo ">> deployed to $CTX (images built here)"; fi
