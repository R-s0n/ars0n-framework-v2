# Build stage: compiles the server and nothing from it ships except the binary.
# Pinned by multi-arch index digest (linux/amd64 + linux/arm64, go1.26.9, published 2026-10-08).
FROM golang:1.26.10-alpine3.24@sha256:87c65a688975c0b1d4585d204874c45ca78354670e3a5f11368c5a492303d696 AS build

# GOTOOLCHAIN=local: never download a different Go toolchain at build time (go.mod needs go 1.26.0,
# which this image already satisfies). No ",direct" in GOPROXY, so modules come only from the proxy
# and every one is checked against go.sum and sum.golang.org. CGO_ENABLED=0: the server has no cgo,
# and a static binary runs in the minimal runtime stage below.
ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOPROXY=https://proxy.golang.org CGO_ENABLED=0

WORKDIR /src

COPY go.mod go.sum ./
# go mod download over the module proxy, retried around transient proxy errors
RUN for i in 1 2 3 4 5; do go mod download && break; [ "$i" = 5 ] && exit 1; echo "retry $i: transient Go proxy error"; sleep $((i * 5)); done \
 && go mod verify

COPY . .

RUN go build -o /out/main .

# Runtime stage. This container mounts the host's /var/run/docker.sock, so it carries only what it
# runs: the server binary and the docker CLI (every scan is a `docker exec/run/cp` against the host
# daemon). No Go toolchain, compiler, git or docker engine.
# Pinned by multi-arch index digest (linux/amd64 + linux/arm64, published 2026-09-17).
FROM alpine:3.24.3@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a

# apk upgrade pulls the current signed Alpine security fixes (ca-certificates 20261020+ drops the
# compromised emSign roots, plus musl/openssl/zlib). docker-cli is the client only. The build fails
# if the bundle Go reads is missing or empty, or still contains emSign ECC Root CA - G3 (matched by
# that certificate's first base64 line; Alpine's bundle has no label comments to grep for, so
# grepping the CA name could never fail). Retried around mirror hiccups.
RUN for i in 1 2 3 4 5; do apk upgrade --no-cache && apk add --no-cache docker-cli && break; [ "$i" = 5 ] && exit 1; echo "retry $i: transient apk error"; sleep $((i * 5)); done \
 && test -s /etc/ssl/certs/ca-certificates.crt \
 && ! grep -qF 'MIICTjCCAdOgAwIBAgIKPPYHqWhwDtqLhDAKBggqhkjOPQQDAzBrMQswCQYDVQQG' /etc/ssl/certs/ca-certificates.crt \
 && docker --version

WORKDIR /app

COPY --from=build /out/main /app/main

RUN mkdir -p /app/temp && chmod -R 777 /app/temp

EXPOSE 8443

CMD ["./main"]
