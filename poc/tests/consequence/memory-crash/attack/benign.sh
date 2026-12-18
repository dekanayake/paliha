#!/usr/bin/env bash
# Small body -> processes fine. Prints HTTP_<code>.
set -uo pipefail
TARGET="${1:?base url required}"
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 20 -X POST \
  --data-binary 'hello' "${TARGET}/process" || echo 000)
echo "HTTP_${code}"
