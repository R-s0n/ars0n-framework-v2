# Built from source at a pinned commit, not pulled as projectdiscovery/katana.
#
# The published images pair a binary with a frozen Alpine chromium (150 in v1.7.0) and a go.sum with
# published advisories (pgx/v5 among them). Building here lets the toolchain and those modules move,
# and pairs katana with a browser that gets Debian security updates.
#
# Pinned, not floating. companyOptionsKatana.go is written against measured behaviour of one version
# (its notes say v1.7.0); every flag the server passes was re-checked against v1.8.0, but the
# measured output line counts in that file should be re-measured before relying on them.
#
# go.mod and go.sum next to this file are upstream's at the pinned commit plus `go get` bumps
# (x/net v0.60.0, pgx/v5 v5.9.2, goldmark v1.7.17, klauspost/compress v1.18.7). -mod=readonly fails
# the build rather than re-resolving anything, and every module is checked against go.sum and the
# Go checksum DB.
ARG ARS0N_BASE_CHROMIUM=ars0n-base-chromium:v2
FROM golang:1.26.10-trixie@sha256:fd9a91f0ece5664556f4851d06dce5e5b505a71166dffd385a03ba9d200b6983 AS build
ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOPROXY=https://proxy.golang.org CGO_ENABLED=0
# v1.8.0. A tag can be moved upstream, a commit cannot, so the fetch is by SHA and asserted.
# The tag is then created LOCALLY on that commit only so `go build` stamps the real version into
# the build info; without it a dirty shallow checkout records a pseudo-version
# (v0.0.0-<date>-<sha>+dirty) that vulnerability scanners read as an ancient release.
ARG KATANA_VERSION=v1.8.0
ARG KATANA_COMMIT=35267ac5c8ff1db9694a319d0eb466ed97b0969f
RUN git init -q /src \
    && git -C /src remote add origin https://github.com/projectdiscovery/katana.git \
    && git -C /src fetch -q --depth 1 origin "$KATANA_COMMIT" \
    && git -C /src checkout -q --detach FETCH_HEAD \
    && test "$(git -C /src rev-parse HEAD)" = "$KATANA_COMMIT" \
    && git -C /src tag "$KATANA_VERSION"
COPY go.mod go.sum /src/
WORKDIR /src
# Katana sends the headers of -H with neither robots.txt and sitemap.xml nor anything its headless browser
# loads. The patch adds them, in the browser only for hosts in scope, because they can carry a session.
COPY send-headers.patch /tmp/
RUN sed 's/\r$//' /tmp/send-headers.patch | git -C /src apply --verbose -
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go mod download && go mod verify \
    && go build -trimpath -o /out/katana ./cmd/katana

# Shared Debian trixie + Chromium base (deduplicates ~350 MB Chromium across katana/nuclei/pphack/tinja
# and already runs trixie-security upgrades, emSign CA checks, chromium-policy.json, and chrome symlinks).
FROM ${ARS0N_BASE_CHROMIUM}
# HEADLESS MODE MUST NEVER DOWNLOAD A BROWSER AT SCAN TIME.
# Pre-seed go-rod cache paths under the non-root user's HOME with symlinks to Debian Chromium.
RUN mkdir -p /home/ars0n/.cache/rod/browser/chromium-1321438 /home/ars0n/.cache/rod/browser/chromium-1520797742 \
    && ln -sf /usr/bin/chromium /home/ars0n/.cache/rod/browser/chromium-1321438/chrome \
    && ln -sf /usr/bin/chromium /home/ars0n/.cache/rod/browser/chromium-1520797742/chrome-headless-shell \
    && chown -R 1000:1000 /home/ars0n
COPY --from=build /out/katana /usr/local/bin/katana

ENV HOME=/home/ars0n \
    XDG_CACHE_HOME=/home/ars0n/.cache \
    XDG_CONFIG_HOME=/home/ars0n/.config

WORKDIR /app
USER ars0n

RUN katana -version

ENTRYPOINT ["katana"]
