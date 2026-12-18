#!/usr/bin/env bash
# Wait for the GCP k3s cluster, then write ~/.kube/shield-gcp.yaml with
# context "shield-gcp". Re-run after every VM stop/start (the IP changes).
set -euo pipefail
cd "$(dirname "$0")"

IP=$(terraform output -raw server_ip)
USER_=$(terraform output -raw ssh_user)
OUT="$HOME/.kube/shield-gcp.yaml"
SSH=(ssh -o StrictHostKeyChecking=accept-new -o ConnectTimeout=5 "$USER_@$IP")

echo ">> waiting for SSH and k3s on $IP (first boot takes ~5 min)"
for i in $(seq 1 90); do
  if "${SSH[@]}" 'test -f /etc/rancher/k3s/k3s.yaml' 2>/dev/null; then break; fi
  [ "$i" = 90 ] && { echo "timed out; check: ${SSH[*]} sudo tail /var/log/shield-startup.log"; exit 1; }
  sleep 10
done

mkdir -p "$HOME/.kube"
"${SSH[@]}" 'cat /etc/rancher/k3s/k3s.yaml' \
  | sed -e "s#https://127.0.0.1:6443#https://$IP:6443#" \
        -e 's/^\([[:space:]-]*\)name: default$/\1name: shield-gcp/' \
        -e 's/^\([[:space:]]*\)cluster: default$/\1cluster: shield-gcp/' \
        -e 's/^\([[:space:]]*\)user: default$/\1user: shield-gcp/' \
        -e 's/^current-context: default$/current-context: shield-gcp/' \
  > "$OUT"
chmod 600 "$OUT"

echo ">> waiting for 2 Ready nodes"
for i in $(seq 1 60); do
  n=$(KUBECONFIG="$OUT" kubectl get nodes --no-headers 2>/dev/null | awk '$2=="Ready"' | wc -l | tr -d ' ')
  [ "$n" = 2 ] && break
  [ "$i" = 60 ] && { echo "only $n node(s) Ready"; break; }
  sleep 10
done
KUBECONFIG="$OUT" kubectl get nodes -o wide
echo ">> BPF LSM on each node:"
for ip in "$IP" "$(terraform output -raw worker_ip)"; do
  printf '%s: ' "$ip"; ssh -o StrictHostKeyChecking=accept-new "$USER_@$ip" cat /sys/kernel/security/lsm; echo
done
echo
echo "Wrote $OUT. Use it with:"
echo "  export KUBECONFIG=\$HOME/.kube/config:$OUT"
