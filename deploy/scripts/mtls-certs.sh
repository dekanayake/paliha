#!/usr/bin/env bash
# Creates a private CA and the certificates for multi-cluster push:
#   <out>/ca.crt, ca.key                    the CA (keep ca.key offline)
#   <out>/central.crt, central.key          central hub server; SANs = the
#                                           given DNS names / IPs
#   <out>/<cluster>.crt, <cluster>.key      one client cert per cluster hub,
#                                           CN = cluster name (the central hub
#                                           only accepts a snapshot for the
#                                           cluster named in the certificate)
# Usage: mtls-certs.sh <out-dir> <central SANs, comma separated> <cluster>...
#   e.g. mtls-certs.sh certs "DNS:shield-hub-central.shield-system.svc,IP:172.18.0.2" kind-shield-test kind-shield-member
set -euo pipefail
OUT="${1:?out dir}"; SANS="${2:?central SANs}"; shift 2
[[ $# -ge 1 ]] || { echo "at least one cluster name"; exit 1; }
mkdir -p "$OUT"; cd "$OUT"
DAYS=365
[[ -f ca.key ]] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days $((DAYS*3)) \
  -keyout ca.key -out ca.crt -subj "/CN=shield-multicluster-ca" 2>/dev/null
sign() { # name cn ext
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -out "$1.csr" -subj "/CN=$2" 2>/dev/null
  openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days $DAYS -out "$1.crt" -extfile <(printf '%s' "$3") 2>/dev/null
  rm -f "$1.csr"
}
sign central shield-central "subjectAltName=$SANS
extendedKeyUsage=serverAuth"
for c in "$@"; do
  [[ "$c" =~ ^[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?$ ]] || { echo "bad cluster name $c"; exit 1; }
  sign "$c" "$c" "extendedKeyUsage=clientAuth"
done
chmod 600 ./*.key
echo "certificates in $OUT: ca.crt central.crt $(printf '%s.crt ' "$@")"
