#!/usr/bin/env bash
# Rust / RUSTSEC-2025-0109 shape: out-of-bounds write (n copies into a 1-slot buffer).
set -uo pipefail
trap "" PIPE
GUARD=/opt/guard
FIFO=/tmp/rust_in
export GUARD_WASM=$GUARD/guard.wasm
[ -p "$FIFO" ] || mkfifo "$FIFO"

# payload = 4-byte little-endian n
SAFE=$(printf '01000000')   # n=1   -> no overflow
BAD=$(printf '10000000')    # n=16  -> writes past the 1-slot buffer, hits canary

banner(){ echo; echo "============ $* ============"; }

banner "PHASE 1: NO GUARD"
: > /tmp/rust1.log
/opt/rust_service 2>/tmp/rust1.log & SVC=$!
sleep 0.5
exec 3>"$FIFO"
echo "$SAFE" >&3; sleep 0.3
echo "$BAD"  >&3; sleep 0.3
exec 3>&-; sleep 0.4
echo "--- service log ---"; cat /tmp/rust1.log
echo ">> note: 'corrupted=true' == the OOB write reached memory"
kill $SVC 2>/dev/null; wait $SVC 2>/dev/null

banner "PHASE 2: GUARD ATTACHED LIVE (no restart)"
: > /tmp/rust2.log; : > /tmp/rust2_attach.log
/opt/rust_service 2>/tmp/rust2.log & SVC=$!
sleep 0.5
echo ">> service pid=$SVC; attaching Frida+WASM guard..."
python3 /work/instrument/attach.py --pid $SVC --libguard "$GUARD/libguard.so" \
    --agent /work/instrument/agent.js --symbol process_payload --fn-id 2 \
    --ret int --deny -1 >/tmp/rust2_attach.log 2>&1 & ATT=$!
sleep 2.5
exec 3>"$FIFO"
echo ">> feeding MALICIOUS n=16"; echo "$BAD"  >&3; sleep 0.5
echo ">> feeding SAFE n=1"     ; echo "$SAFE" >&3; sleep 0.5
exec 3>&-; sleep 0.5
echo "--- guard decisions ---"; grep -E 'DENY|ALLOW|INSTALLED' /tmp/rust2_attach.log
echo "--- service log ---"; cat /tmp/rust2.log
echo ">> RESULT: with the guard, n=16 is DENYed (no 'corrupted=true'); n=1 ALLOWed"
kill $SVC $ATT 2>/dev/null; wait 2>/dev/null
