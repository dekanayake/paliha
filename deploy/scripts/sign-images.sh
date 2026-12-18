#!/usr/bin/env bash
# Sign and verify the shield images with cosign, in a local registry.
#   1. local registry (registry:2) on 127.0.0.1:5001, also reachable from the
#      kind nodes as shield-registry:5000
#   2. push shield-agent:dev and shield-hub:dev; sign each by digest with a
#      cosign key pair (.secrets/cosign/, created once, password from
#      COSIGN_PASSWORD or a generated one kept next to the key)
#   3. verify both; then two checks that must FAIL: an unsigned image, and
#      a different image pushed under a signed tag
# Signatures stay in the local registry: nothing is uploaded to the public
# Sigstore transparency log (--tlog-upload=false).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
KEYS="$ROOT/.secrets/cosign"
REG=localhost:5001
COSIGN_IMG=gcr.io/projectsigstore/cosign:v2.4.1
KIND_CLUSTER="${KIND_CLUSTER:-shield-test}"
mkdir -p "$KEYS"; chmod 700 "$ROOT/.secrets" "$KEYS"
[[ -f "$ROOT/.secrets/.gitignore" ]] || echo '*' > "$ROOT/.secrets/.gitignore"

if ! docker ps --format '{{.Names}}' | grep -qx shield-registry; then
  docker rm -f shield-registry >/dev/null 2>&1 || true
  docker run -d --restart=always -p 127.0.0.1:5001:5000 --name shield-registry registry:2.8.3 >/dev/null
fi
docker network connect kind shield-registry >/dev/null 2>&1 || true

if [[ -z "${COSIGN_PASSWORD:-}" ]]; then
  [[ -f "$KEYS/password" ]] || (umask 077; openssl rand -base64 24 > "$KEYS/password")
  COSIGN_PASSWORD="$(cat "$KEYS/password")"
fi
export COSIGN_PASSWORD
cosign() { docker run --rm --network host -e COSIGN_PASSWORD -v "$KEYS:/keys" "$COSIGN_IMG" "$@"; }
[[ -f "$KEYS/cosign.key" ]] || cosign generate-key-pair --output-key-prefix /keys/cosign >/dev/null

push() { # local image -> registry ref by digest
  docker tag "$1" "$REG/$2" && docker push -q "$REG/$2" >/dev/null
  docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$REG/$2" | grep "^$REG/${2%%:*}@" | head -1
}
verify() { cosign verify --key /keys/cosign.pub --allow-insecure-registry --insecure-ignore-tlog=true "$1" >/dev/null 2>&1; }

pass=0; fail=0
ok() { echo "   PASS $1"; pass=$((pass+1)); }; bad() { echo "   FAIL $1"; fail=$((fail+1)); }

for img in shield-agent:dev shield-hub:dev; do
  ref=$(push "$img" "$img")
  echo ">> $img -> $ref"
  cosign sign --yes --key /keys/cosign.key --allow-insecure-registry --tlog-upload=false "$ref" >/dev/null 2>&1 || { bad "sign $img"; continue; }
  verify "$ref" && ok "signature verifies for $img" || bad "verify $img"
done

echo ">> negative checks"
unsigned=$(push alpine:latest shield-unsigned:dev)
verify "$unsigned" && bad "unsigned image verified" || ok "unsigned image rejected"
# Swap: push another image under the signed hub tag; the tag now points
# to a digest nobody signed.
docker tag alpine:latest "$REG/shield-hub:dev" && docker push -q "$REG/shield-hub:dev" >/dev/null
verify "$REG/shield-hub:dev" && bad "swapped image verified" || ok "image swapped under a signed tag rejected"
push shield-hub:dev shield-hub:dev >/dev/null   # put the real one back
verify "$REG/shield-hub:dev" && ok "real hub image verifies again" || bad "real hub image after restore"

echo; echo "public key: $KEYS/cosign.pub (give this to admission control)"
echo "SUMMARY: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
