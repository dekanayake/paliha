#!/usr/bin/env bash
# Run every built case/template through Phase A (verify_attack.sh, default) or
# Phase B (verify_guard.sh: run_all.sh guard) and print a summary table.
set -uo pipefail
POC="$(cd "$(dirname "$0")/../.." && pwd)"
CASES=(
  "tests/cases/CVE-2017-5638"
  "tests/cases/CVE-2014-6271"
  "tests/cases/CVE-2017-18342"
  "tests/consequence/memory-crash"
  "tests/cases/CVE-2022-37434"
)
PHASE="${1:-attack}"
declare -a RESULTS
for c in "${CASES[@]}"; do
  ns="vuln-$(grep -E '^CASE=' "$POC/$c/case.env" | cut -d= -f2 | tr '[:upper:]' '[:lower:]')"
  if [ "$PHASE" = guard ]; then  # verify_guard.sh manages its own namespace and context
    out="$(bash "$POC/tests/harness/verify_guard.sh" "$POC/$c" 2>&1)"
  else
    kubectl delete ns "$ns" --wait=true --timeout=90s >/dev/null 2>&1 || true
    out="$(bash "$POC/tests/harness/verify_attack.sh" "$POC/$c" 2>&1)"
  fi
  code=$?
  case $code in 0) verd=PASS;; 4) verd="NOT COVERED";; *) verd=FAIL;; esac
  ev="$(echo "$out" | grep -iE 'exploit response|restarts after|uid=|root:x:0:0|kernel denied' | tail -1 | sed 's/^ *//')"
  RESULTS+=("$verd | $c | $ev")
done
echo; echo "================== SUMMARY =================="
printf '%s\n' "${RESULTS[@]}"
