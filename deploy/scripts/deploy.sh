#!/usr/bin/env bash
# Deploy Paliha (hub + agents) from your laptop. CI only builds; this deploys.
#
#   deploy/scripts/deploy.sh [--target gcp|kind|context] [--images local|ghcr] [--tag TAG]
#                            [--kubeconfig FILE] [--context NAME] [--k3s] [--load-images CMD]
#
#   --target gcp      the Terraform GCP test cluster (deploy/terraform/gcp, k3s)  [default]
#   --target kind     the local kind cluster ($KIND_CLUSTER, default shield-test)
#   --target context  any other cluster: --context NAME (default: current context),
#                     optional --kubeconfig FILE; add --k3s for k3s nodes
#   --images local    build here (docker) and copy to the nodes                   [default]
#                     (gcp: over SSH; kind: kind load; context: --load-images CMD,
#                     which is run as: CMD shield-agent:dev shield-hub:dev)
#   --images ghcr     use the images CI pushed to ghcr.io/$GHCR_OWNER (nodes pull them)
#   --tag TAG         ghcr tag: main (default) or sha-<short commit>
#
# AI reviewer + triage: on when ANTHROPIC_API_KEY is set in your shell. The key
# goes into a Secret through stdin, never on a command line. TRIAGE_AUTO=true
# turns on automatic triage.
set -euo pipefail
cd "$(dirname "$0")/../.."

TARGET=gcp IMAGES=local TAG=main KC= CTX= K3S=0 LOADER=
GHCR_OWNER=${GHCR_OWNER:-dekanayake}
NAMESPACE=${NAMESPACE:-shield-system}
TRIAGE_AUTO=${TRIAGE_AUTO:-false}
KIND_CLUSTER=${KIND_CLUSTER:-shield-test}

usage() { sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
while [ $# -gt 0 ]; do
  case $1 in
    --target)      TARGET=${2:?}; shift 2 ;;
    --images)      IMAGES=${2:?}; shift 2 ;;
    --tag)         TAG=${2:?}; shift 2 ;;
    --kubeconfig)  KC=${2:?}; shift 2 ;;
    --context)     CTX=${2:?}; shift 2 ;;
    --k3s)         K3S=1; shift ;;
    --load-images) LOADER=${2:?}; shift 2 ;;
    -h|--help) usage ;;
    *) echo "unknown option: $1" >&2; usage 1 ;;
  esac
done

case $TARGET in
  gcp)
    KC=$HOME/.kube/shield-gcp.yaml CTX=shield-gcp K3S=1 LOADER=deploy/terraform/gcp/load-images.sh
    [ -f "$KC" ] || { echo "no $KC: run 'make gcp-up' (or 'make gcp-kubeconfig')" >&2; exit 1; } ;;
  kind)
    CTX=kind-$KIND_CLUSTER LOADER="kind load docker-image --name $KIND_CLUSTER" ;;
  context)
    if [ -z "$CTX" ]; then
      CTX=$(kubectl ${KC:+--kubeconfig "$KC"} config current-context)
    fi ;;
  *) echo "--target must be gcp, kind or context" >&2; exit 1 ;;
esac

K=(kubectl ${KC:+--kubeconfig "$KC"} --context "$CTX")
H=(helm ${KC:+--kubeconfig "$KC"} --kube-context "$CTX")
AGENT_VALUES=()
[ "$K3S" = 1 ] && AGENT_VALUES=(-f deploy/helm/shield-agent/values-k3s.yaml)

"${K[@]}" get nodes >/dev/null || { echo "cluster $CTX not reachable" >&2; exit 1; }
echo ">> deploying to $CTX"

# --- images
case $IMAGES in
  local)
    [ -n "$LOADER" ] || { echo "--images local needs --load-images CMD for this cluster (or use --images ghcr)" >&2; exit 1; }
    echo ">> building images"
    docker build -t shield-agent:dev agent
    docker build -t shield-hub:dev hub
    echo ">> copying images to the nodes"
    # shellcheck disable=SC2086 # LOADER is a command with arguments
    $LOADER shield-agent:dev shield-hub:dev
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
