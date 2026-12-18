# Builds the node agent for any CPU (linux/amd64, linux/arm64).
# The build stage always runs on the build machine's own CPU (no emulation):
#   - the eBPF C compiles to BPF bytecode (-target bpfel), which is the same
#     for every little-endian CPU, and CO-RE adapts it to each kernel at load
#   - Go cross-compiles the agent with GOARCH=$TARGETARCH
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS build
ARG TARGETOS=linux
ARG TARGETARCH
RUN apt-get update \
 && apt-get install -y --no-install-recommends clang llvm libbpf-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go generate ./... \
 && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go vet ./... \
 && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags='-s -w' -o /out/shield-agent ./cmd/shield-agent

FROM gcr.io/distroless/static-debian12
COPY --from=build /out/shield-agent /shield-agent
ENTRYPOINT ["/shield-agent"]
