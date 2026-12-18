# PoC results (captured 2026-11-28, Linux container, Frida 17.28.1, Wasmtime 47)

Each demo has **PHASE 1** (no guard → the CVE is reachable) and **PHASE 2**
(the Frida+WASM guard attached to the already-running process, no restart).
The guard runtime (`libguard.so` + `guard.wasm`) was also verified standalone:
`gzip good→ALLOW, gzip bad→DENY, vec n=1→ALLOW, vec n=8→DENY, zip 100→ALLOW,
zip 100000→DENY`.

## C++ — zlib CVE-2022-37434 (gzip EXTRA-field over-write)
```
PHASE 1 (no guard):
  process_payload len=31 inflate=1 ...        # legit gzip decompresses
  Segmentation fault (core dumped)            # malicious gzip -> CVE fires, service dies
PHASE 2 (guard attached live to pid, no restart):
  INSTALLED symbol=process_payload
  DENY  len=212                               # malicious gzip blocked, original never runs
  ALLOW len=31                                # legit gzip allowed
  process_payload len=31 inflate=1 ...        # ...and decompresses
  RESULT: service ALIVE after malicious input
```

## Rust — RUSTSEC-2025-0109 shape (write n copies into a 1-slot buffer)
```
PHASE 1 (no guard):
  process_payload n=1  corrupted=false
  process_payload n=16 corrupted=true         # OOB write reached the canary
PHASE 2 (guard attached live):
  INSTALLED symbol=process_payload
  DENY  len=4                                 # n=16 blocked -> no corruption
  ALLOW len=4                                 # n=1 allowed
  process_payload n=1 corrupted=false
```

## Go — archive/zip CVE-2025-61728 (super-linear entry indexing)
```
PHASE 1 (no guard):
  ProcessPayload count=100    took=4.9ms
  ProcessPayload count=100000 took=2.998s      # super-linear blow-up (DoS)
PHASE 2 (guard attached live, hooked at the cgo seam):
  INSTALLED symbol=ProcessPayload
  DENY  len=4                                  # count=100000 blocked instantly
  ALLOW len=4                                  # count=100 allowed
  ProcessPayload count=100 took=3.5ms
```

## What this establishes
- Frida injected a WASM policy into a **live, unmodified** process (C++, Rust,
  and Go at its cgo seam) and blocked the vulnerable call **without restart or
  rebuild**, while letting legitimate calls through.
- The verdict was computed locally by sandboxed WASM (Wasmtime), no network.
- See `SCOPE.md` for the honest limits (pure-Go internals, inlined/generic code,
  in-process trust boundary).

## Reproduce
```
docker build -t shield-poc:tc -f Dockerfile .
docker run --rm -it --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
  -v "$PWD":/work shield-poc:tc bash scripts/run_all.sh
```
