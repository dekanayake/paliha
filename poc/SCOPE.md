# Scope & honest limits

## What this PoC proves
- A vulnerable **native C-ABI function** in an **already-running** process can be
  intercepted, its arguments inspected by a **sandboxed WASM guard**, and unsafe
  calls blocked — with **no restart, no rebuild, no source change**.
- The decision is **local** (no network, no LLM in the execution path) and
  **fails safe** (guard load error / trap / panic → DENY).
- It works for **C, C++, and Rust** at a stable `extern "C"` symbol, and for
  **Go** at its **cgo / C-ABI seam**.

## What it does NOT prove / known limits

| Limit | Detail |
|-------|--------|
| **Inlined / generic code** | Frida resolves **symbols**. A function that was inlined or monomorphized away has no symbol to replace. Rust is guarded only because `process_payload` is a real `#[no_mangle] extern "C"` seam (`opt-level=0`). |
| **Pure-Go internal calls** | Go's register ABI, movable goroutine stacks, and GC stack scanning make replacing a *pure-Go* function unsafe. We hook Go only where it crosses into C. See `scripts/go_purehook_note.md`. |
| **Argument marshalling** | The guard sees a **bounded byte buffer** extracted from the first argument. Rich/nested structs would need a per-function descriptor and a validated copy — not implemented here. |
| **The C++ crash is best-effort** | CVE-2022-37434's over-read depends on buffer/stream layout. PHASE 1 may or may not visibly crash on a given run; the guard blocks the documented **trigger shape** regardless. |
| **Not a kernel boundary** | An in-process guard runs in the target's address space. Determined in-process code could tamper with it. Keep kernel/network controls (eBPF/LSM, NetworkPolicy, Istio) for hard blocks. |
| **Platform** | Frida live-attach needs Linux + `CAP_SYS_PTRACE`. It does **not** work on macOS (SIP). This PoC runs in a Linux container. |

## Mapping to the production design (the 12 components)
This PoC implements the **execution core**: instrumentation provider (agent.js),
in-process guard runtime + WASM engine (libguard.so + Wasmtime), guard ABI, and
argument marshalling. Not built here (design only): the Kubebuilder operator,
node agent/DaemonSet, OCI distribution + Cosign verification, canary/rollback
manager, and Prometheus/OTel wiring.
