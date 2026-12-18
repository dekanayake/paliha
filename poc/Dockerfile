# Toolchain image for the Frida+WASM runtime-guard PoC.
# Build once; then mount the poc/ dir and run scripts/*.sh inside.
FROM debian:bookworm

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential clang pkg-config curl wget git ca-certificates xxd \
      python3 python3-pip python3-venv procps \
    && rm -rf /var/lib/apt/lists/*

# --- Frida (live attach engine) ---
RUN pip3 install --break-system-packages --no-cache-dir frida frida-tools

# --- Vulnerable zlib 1.2.11 built from source (CVE-2022-37434) ---
RUN cd /tmp && wget -q https://zlib.net/fossils/zlib-1.2.11.tar.gz \
    && tar xzf zlib-1.2.11.tar.gz && cd zlib-1.2.11 \
    && ./configure --prefix=/opt/zlib1211 \
    && make -j4 && make install

# --- Rust + wasm32 target (for guard.wasm and libguard.so) ---
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
ENV PATH="/root/.cargo/bin:${PATH}"
RUN rustup target add wasm32-unknown-unknown

# --- Go 1.25.3 (archive/zip CVE-2025-61728 lives in <=1.25.5) ---
RUN cd /tmp && wget -q https://go.dev/dl/go1.25.3.linux-amd64.tar.gz \
    && tar -C /usr/local -xzf go1.25.3.linux-amd64.tar.gz
ENV PATH="/usr/local/go/bin:${PATH}"
ENV GOFLAGS=-mod=mod

WORKDIR /work
CMD ["/bin/bash"]
