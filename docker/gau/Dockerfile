# Native multi-arch (linux/amd64 + linux/arm64) GAU v2.2.4 built from source at its pinned release
# commit instead of pulling the upstream amd64-only, EOL Alpine 3.17 sxcurity/gau image.
# Built on Go 1.26.10 with static CGO_ENABLED=0 binary on the shared hardened Alpine 3.24 base.
ARG ARS0N_BASE_ALPINE=ars0n-base-alpine:v2
FROM golang:1.26.10-trixie@sha256:fd9a91f0ece5664556f4851d06dce5e5b505a71166dffd385a03ba9d200b6983 AS build

ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOPROXY=https://proxy.golang.org CGO_ENABLED=0

ARG GAU_VERSION=v2.2.4
ARG GAU_COMMIT=5d4e1270e632732756fe98717520c43c86e8bd18

RUN git init -q /src \
    && git -C /src remote add origin https://github.com/lc/gau.git \
    && git -C /src fetch -q --depth 1 origin "$GAU_COMMIT" \
    && git -C /src checkout -q --detach FETCH_HEAD \
    && test "$(git -C /src rev-parse HEAD)" = "$GAU_COMMIT" \
    && git -C /src tag "$GAU_VERSION"

WORKDIR /src
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    for i in 1 2 3 4 5; do GODEBUG=http2client=0 go mod download && break; [ "$i" = 5 ] && exit 1; echo "retry $i: transient Go module proxy error"; sleep $((i * 5)); done \
    && go mod verify \
    && go build -trimpath -o /out/gau ./cmd/gau

FROM ${ARS0N_BASE_ALPINE}

COPY --from=build /out/gau /usr/local/bin/gau
RUN gau --version

WORKDIR /app
ENV HOME=/home/ars0n
USER ars0n
ENTRYPOINT ["gau"]
