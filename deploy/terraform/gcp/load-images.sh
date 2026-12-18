#!/usr/bin/env bash
# Copy locally built images into k3s on both GCP nodes (no registry needed),
# the cloud equivalent of `kind load docker-image`.
#   ./load-images.sh shield-agent:dev shield-hub:dev shield-local/acme-media:1 ...
set -euo pipefail
cd "$(dirname "$0")"
[ $# -gt 0 ] || { echo "usage: $0 IMAGE [IMAGE...]"; exit 1; }

USER_=$(terraform output -raw ssh_user)
for ip in $(terraform output -raw server_ip) $(terraform output -raw worker_ip); do
  echo ">> $ip: $*"
  docker save "$@" | ssh -o StrictHostKeyChecking=accept-new "$USER_@$ip" 'sudo k3s ctr images import -'
done
