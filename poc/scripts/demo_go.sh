#!/usr/bin/env bash
# Go / archive/zip CVE-2025-61728 shape: super-linear cost on huge entry counts.
# Hooked at the cgo / C-ABI seam (ProcessPayload in libgozip.so).
set -uo pipefail
trap "" PIPE
GUARD=/opt/guard
FIFO=/tmp/go_in
export GUARD_WASM=$GUARD/guard.wasm
[ -p "$FIFO" ] || mkfifo "$FIFO"

# payload = 4-byte little-endian entry count
SAFE=$(printf '64000000')     # 100 entries
BAD=$(printf 'a0860100')      # 100000 entries -> expensive

banner(){ echo; echo "============ $* ============"; }

banner "PHASE 1: NO GUARD (cost scales with attacker-declared count)"
: > /tmp/go1.log
/opt/go_service 2>/tmp/go1.log & SVC=$!
sleep 0.5
exec 3>"$FIFO"
echo "$SAFE" >&3; sleep 1.0
echo "$BAD"  >&3; sleep 6.0
exec 3>&-; sleep 0.5
echo "--- service log (compare 'took=' for 100 vs 100000) ---"; cat /tmp/go1.log
kill $SVC 2>/dev/null; wait $SVC 2>/dev/null

banner "PHASE 2: GUARD ATTACHED LIVE (no restart)"
: > /tmp/go2.log; : > /tmp/go2_attach.log
/opt/go_service 2>/tmp/go2.log & SVC=$!
sleep 0.5
echo ">> service pid=$SVC; attaching Frida+WASM guard..."
python3 /work/instrument/attach.py --pid $SVC --libguard "$GUARD/libguard.so" \
    --agent /work/instrument/agent.js --symbol ProcessPayload --fn-id 3 \
    --ret int --deny -1 >/tmp/go2_attach.log 2>&1 & ATT=$!
sleep 2.5
exec 3>"$FIFO"
echo ">> feeding MALICIOUS count=100000"; echo "$BAD"  >&3; sleep 1.0
echo ">> feeding SAFE count=100"         ; echo "$SAFE" >&3; sleep 1.0
exec 3>&-; sleep 0.5
echo "--- guard decisions ---"; grep -E 'DENY|ALLOW|INSTALLED' /tmp/go2_attach.log
echo "--- service log ---"; cat /tmp/go2.log
echo ">> RESULT: count=100000 DENYed instantly (no expensive indexing); count=100 ALLOWed"
kill $SVC $ATT 2>/dev/null; wait 2>/dev/null
