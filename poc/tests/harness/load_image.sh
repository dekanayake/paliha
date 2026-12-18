#!/usr/bin/env bash
# Load a local Docker image into whatever local Kubernetes cluster is active, so
# the pod can start with imagePullPolicy: IfNotPresent. Cluster-agnostic:
#   - kind         -> kind load docker-image
#   - minikube     -> minikube image load
#   - anything else-> assume the node can pull from a registry (no-op + warn)
# Usage: load_image.sh <image[:tag]>
set -uo pipefail
IMG="${1:?usage: load_image.sh <image>}"
CTX="$(kubectl config current-context 2>/dev/null || echo '')"

echo ">> pulling ${IMG} on host docker..."
docker pull "$IMG" >/dev/null 2>&1 || true

case "$CTX" in
  kind-*)
    CLUSTER="${CTX#kind-}"
    echo ">> kind cluster '${CLUSTER}': kind load docker-image"
    kind load docker-image "$IMG" --name "$CLUSTER"
    ;;
  minikube|shield-local)
    echo ">> minikube profile '${CTX}': minikube image load"
    minikube image load "$IMG" --profile "$CTX"
    ;;
  *)
    echo "!! context '${CTX}' is not kind/minikube — assuming the node pulls ${IMG} from a registry."
    echo "   (no local load performed)"
    ;;
esac
echo ">> done."
