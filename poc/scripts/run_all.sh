#!/usr/bin/env bash
# Build everything, then run all three language demos. Run inside the container.
set -uo pipefail
cd /work
bash scripts/build.sh || { echo "BUILD FAILED"; exit 1; }
for d in cpp rust go; do
  echo
  echo "##################################################################"
  echo "#   DEMO: $d"
  echo "##################################################################"
  bash "scripts/demo_${d}.sh"
done
echo
echo "All demos complete."
