# Build stage: compiles the server and nothing from it ships except the binary.
# Pinned by multi-arch index digest (linux/amd64 + linux/arm64, go1.26.9, published 2026-10-08).
ARG ARS0N_BASE_ALPINE=ars0n-base-alpine:v2
FROM golang:1.26.10-alpine3.24@sha256:87c65a688975c0b1d4585d204874c45ca78354670e3a5f11368c5a492303d696 AS build

# GOTOOLCHAIN=local: never download a different Go toolchain at build time (go.mod needs go 1.26.0,
# which this image already satisfies). No ",direct" in GOPROXY, so modules come only from the proxy
# and every one is checked against go.sum and sum.golang.org. CGO_ENABLED=0: the server has no cgo,
# and a static binary runs in the minimal runtime stage below.
ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOPROXY=https://proxy.golang.org CGO_ENABLED=0

WORKDIR /src

COPY go.mod go.sum ./
# go mod download over the module proxy, retried around transient proxy errors
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    for i in 1 2 3 4 5; do go mod download && break; [ "$i" = 5 ] && exit 1; echo "retry $i: transient Go proxy error"; sleep $((i * 5)); done \
 && go mod verify

COPY . .

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build -o /out/main . \
 && go build -o /out/docker-shim ./cmd/docker-shim

# Runtime stage. This container has NO /var/run/docker.sock mount and NO raw docker-cli.
# All container scan executions are forwarded through /usr/local/bin/docker (the broker client shim)
# to the isolated docker-broker service over control-net, which enforces strict allowlist policy.
# Pinned by multi-arch index digest (linux/amd64 + linux/arm64, published 2026-09-17).
FROM ${ARS0N_BASE_ALPINE}

# apk upgrade pulls the current signed Alpine security fixes (ca-certificates 20261020+ drops the
# compromised emSign roots, plus musl/openssl/zlib). The build fails if the bundle Go reads is
# missing or empty, or still contains emSign ECC Root CA - G3.

WORKDIR /app

COPY --from=build /out/main /app/main
COPY --from=build /out/docker-shim /usr/local/bin/docker
RUN chmod 0755 /usr/local/bin/docker && docker --version

# A new volume takes the owner and mode of these folders. /run/broker is the same in the docker-broker.
RUN mkdir -p /app/temp /run/session-keeper /run/ffuf /run/broker \
    && chown 1000:1000 /app/temp /run/session-keeper /run/ffuf /run/broker \
    && chmod 0700 /app/temp /run/broker

ENV HOME=/home/ars0n
USER ars0n

EXPOSE 8443

CMD ["./main"]
