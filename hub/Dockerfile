# Builds the hub for any CPU (linux/amd64, linux/arm64). Tests run on the
# build machine's own CPU; the binary is cross-compiled with GOARCH.
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS build
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go vet ./... \
 && CGO_ENABLED=0 go test ./... \
 && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags='-s -w' -o /out/shield-hub ./cmd/shield-hub

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/shield-hub /shield-hub
USER nonroot
ENTRYPOINT ["/shield-hub"]
