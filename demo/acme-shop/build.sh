#!/usr/bin/env bash
# Builds the ACME Shop images: v1 (vulnerable) and v2 (patched).
set -euo pipefail
cd "$(dirname "$0")/images"
docker build -t shield-local/acme-storefront:1 storefront
docker build -t shield-local/acme-orders:1 orders
docker build -t shield-local/acme-orders:2 --build-arg PYYAML=5.4.1 --build-arg SAFE_YAML=1 orders
docker build -t shield-local/acme-invoices:2 invoices
docker build -t shield-local/acme-media:1 media
docker build -t shield-local/acme-media:2 --build-arg ZLIB=1.2.13 media
