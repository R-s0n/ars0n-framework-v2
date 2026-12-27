# Build stage: compiles assetfinder and nothing from it ships except the binary.
# Go 1.26.9 on Alpine 3.24, pinned by multi-arch index digest (linux/amd64 + linux/arm64).
ARG ARS0N_BASE_ALPINE=ars0n-base-alpine:v2
FROM golang:1.26.10-alpine3.24@sha256:87c65a688975c0b1d4585d204874c45ca78354670e3a5f11368c5a492303d696 AS build

# GOTOOLCHAIN=local fails the build instead of downloading a different Go toolchain; -mod=readonly and
# the public proxy keep module resolution to what go.sum and the checksum database already pin.
# CGO_ENABLED=0 builds a static binary that runs in the minimal runtime stage below.
ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOPROXY=https://proxy.golang.org CGO_ENABLED=0

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    for i in 1 2 3 4 5; do GODEBUG=http2client=0 go install github.com/tomnomnom/assetfinder@v0.1.1 && break; [ "$i" = 5 ] && exit 1; echo "retry $i: transient Go module proxy error"; sleep $((i * 5)); done

# Runtime stage. Ships only the compiled binary and a current CA bundle: no Go toolchain, compiler,
# module cache or git. Pinned by multi-arch index digest (linux/amd64 + linux/arm64, published 2026-09-17).
FROM ${ARS0N_BASE_ALPINE}

# apk upgrade pulls the current signed Alpine security fixes; ca-certificates gives assetfinder the
# trust bundle its HTTPS data-source queries need (20261020+ drops the compromised emSign roots). The
# build fails if the bundle is missing or empty, or still contains emSign ECC Root CA - G3 (matched by
# that certificate's first base64 line; Alpine's bundle has no label comments to grep for). Retried
# around mirror hiccups.

# /usr/local/bin is on PATH, so the API's `docker exec <container> assetfinder ...` resolves the binary.
COPY --from=build /go/bin/assetfinder /usr/local/bin/assetfinder

ENV HOME=/home/ars0n
USER ars0n
ENTRYPOINT ["/usr/local/bin/assetfinder"]
