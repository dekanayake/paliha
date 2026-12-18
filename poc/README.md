# Runtime Function Guard PoC — Frida + WASM for Go, Rust, C++

Proves one claim: a **known-CVE function in an already-running process can be
guarded live** — no source change, no image rebuild, no restart — by injecting
a WebAssembly policy with Frida. The guard allows legitimate calls and blocks
the ones that match a CVE's trigger condition. Inspired by OpenAI/Cisco
*Shirudo*, extended beyond the JVM to native code.

## Vulnerabilities tested (real, documented)

| Lang | CVE / advisory | Bug | Guard rule (`fn_id`) |
|------|----------------|-----|----------------------|
| C++  | **CVE-2022-37434** (zlib ≤1.2.12) | heap over-read via gzip EXTRA field in `inflateGetHeader` | deny gzip with `FEXTRA` + oversized `XLEN` (1) |
| Rust | **RUSTSEC-2025-0109** shape | OOB write: `n` copies into a 1-slot buffer | deny `n > 1` (2) |
| Go   | **CVE-2025-61728** (archive/zip ≤1.25.5) | super-linear indexing on huge entry counts | deny declared entry count > 10000 (3) |

## How it works

```
already-running process
   └─ vulnerable fn (process_payload / ProcessPayload)
        └─ Frida Gum Interceptor.replace     (instrument/agent.js)
             └─ libguard.so  (Wasmtime host) (guard-runtime/)
                  └─ guard.wasm  (sandboxed) (guard/)
                       └─ ALLOW → run original   DENY → safe error, original skipped
```

- **No network / no LLM in the hot path.** The verdict is computed locally by
  WASM. The module is compiled once at install, instantiated per call, fuel-
  limited, with no WASI/imports/filesystem/network. Fails safe (error → deny).
- **Live attach** is done by `instrument/attach.py` via `frida.attach(pid)`.

## Run it

Requires Docker (Linux). Frida live-attach does **not** work on macOS — see
`SCOPE.md`.

```bash
cd poc
docker build -t shield-poc:tc -f Dockerfile .
docker run --rm -it \
  --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
  -v "$PWD":/work shield-poc:tc \
  bash scripts/run_all.sh
```

Each demo prints **PHASE 1** (no guard, vulnerable path reachable) and
**PHASE 2** (guard attached to the live process; malicious input blocked,
legitimate input allowed).

## Layout

| Path | What |
|------|------|
| `guard/` | the WASM guard (Rust → `wasm32-unknown-unknown`) |
| `guard-runtime/` | `libguard.so`: Wasmtime host, `guard_eval` C ABI |
| `instrument/agent.js` | Frida Gum agent: `Interceptor.replace` + guard call |
| `instrument/attach.py` | Frida Core live attacher (no restart) |
| `targets/{cpp,rust,go}` | the vulnerable services |
| `scripts/` | build + per-language demos |

## Honest limits
See `SCOPE.md` and `scripts/go_purehook_note.md`. Short version: this guards at
**C-ABI function symbols**. Inlined/generic Rust and pure-Go internal calls are
**not** safe interception targets; Go is reached only at its cgo seam.
