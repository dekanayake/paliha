#!/usr/bin/env bash
# Build everything inside the toolchain container. Run from /work.
set -euo pipefail
ROOT=/work
OUT=/opt/guard
mkdir -p "$OUT"

echo "=== [1/5] guard.wasm (sandboxed WASM guard) ==="
cd "$ROOT/guard"
cargo build --release --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/guard.wasm "$OUT/guard.wasm"
ls -l "$OUT/guard.wasm"

echo "=== [2/5] libguard.so (Wasmtime in-process runtime) ==="
cd "$ROOT/guard-runtime"
cargo build --release
cp target/release/libguard.so "$OUT/libguard.so"
ls -l "$OUT/libguard.so"

echo "=== [3/5] C++ service (vulnerable zlib 1.2.11) ==="
cd "$ROOT/targets/cpp"
# -rdynamic so process_payload lands in the dynamic symbol table for Frida.
# No ASan: the CVE-2022-37434 over-write faults as a normal SIGSEGV, which
# terminates the process cleanly (a crash == the DoS we are demonstrating).
g++ -O0 -g -fno-inline -rdynamic -o /opt/cpp_service service.cpp \
    -I/opt/zlib1211/include /opt/zlib1211/lib/libz.a
echo "built /opt/cpp_service"

echo "=== [4/5] Rust service ==="
cd "$ROOT/targets/rust"
RUSTFLAGS="-C link-arg=-rdynamic" cargo build --release
cp target/release/rust_service /opt/rust_service
echo "built /opt/rust_service"

echo "=== [5/5] Go c-shared lib + C harness ==="
cd "$ROOT/targets/go"
go build -buildmode=c-shared -o /opt/libgozip.so gozip.go
gcc -O0 -g -o /opt/go_service harness.c -I/opt -L/opt -lgozip -Wl,-rpath,/opt
echo "built /opt/go_service"

echo "=== build complete ==="
