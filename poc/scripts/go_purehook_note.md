# Why Go is hooked at the cgo seam, not in pure-Go code

The user asked for a best-effort attempt at Go. Here is the honest result.

## The reliable path (used in the demo)
`gozip.go` is built with `-buildmode=c-shared`, exporting `ProcessPayload` with
C linkage. The C harness calls it across the C ABI, and Frida replaces it there.
This works exactly like C/C++ because, at that boundary, Go is following the
platform C calling convention and the call is made on an OS thread stack.

## The experimental path (why we do NOT block in pure-Go)
Replacing a *pure-Go* function (e.g. `archive/zip.(*Reader).Open` directly) with
Frida is unsafe for concrete, documented reasons:

1. **Register ABI with no callee-saved registers** — since Go 1.17 the internal
   ABI passes args/results in registers and keeps *no* register live across a
   call. A trampoline that clobbers registers corrupts caller state unless it
   saves/restores everything precisely for that build.
2. **Movable, bounded goroutine stacks** — each function's prologue checks the
   stack bound stored in the `g` struct; the runtime can copy/grow the stack and
   must find every live pointer. Extra frames injected by a trampoline break
   those invariants and can corrupt memory during a stack move or GC.
3. **The current-goroutine pointer** lives in TLS (amd64) / a dedicated register;
   a hook that calls back into Go must not disturb it.
4. **Inlining** — small Go functions are inlined, so the symbol you want to hook
   may not exist as a single callable site.

You *can* read-only trace some pure-Go functions, but **blocking** (replacing the
body and returning early) is not safe to ship. So the guard boundary for Go is
the cgo/C-ABI seam, or — better in production — an eBPF/LSM or Istio layer
outside the process.

Sources: Go internal ABI spec (`src/cmd/compile/abi-internal`), the register
calling-convention proposal (golang.org/issue/40724), MetalBear "Hooking Go
from Rust", Quarkslab "challenges of dynamically hooking golang".
