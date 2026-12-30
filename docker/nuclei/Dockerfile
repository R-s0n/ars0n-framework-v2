# nuclei is built from source at a pinned commit.
#
# This used to download the v3.3.8 release zip with no checksum. 3.3.8 is inside seven nuclei
# advisories, including a Goja JavaScript RCE through custom templates (GHSA-vxg7-f2jj-jmqm), and its
# go1.21 binary carries many standard-library and dependency advisories. v3.11.1 is outside every
# advisory range. Building here also lets the toolchain and a few modules move: go.mod and go.sum next
# to this file are upstream's at the pinned commit plus `go get` bumps (x/net v0.60.0, grpc v1.83.2,
# go-git v5.19.2, kin-openapi v0.149.0, and moby/sys/user v0.4.1 for GO-2026-6686, which is listed in
# go.mod but not compiled into nuclei). -mod=readonly fails the build rather than re-resolving
# anything, and every module is checked against go.sum and the Go checksum DB.
#
# BEHAVIOUR CHANGES FROM 3.3.8 THAT REACH THE FRAMEWORK: since v3.11 nuclei skips UNSIGNED
# javascript: templates (that is the RCE fix), so unsigned custom JS templates under /custom_templates
# no longer run; sign them with `nuclei -sign`. Since v3.10, MySQL allowAllFiles needs -lfa.
ARG ARS0N_BASE_CHROMIUM=ars0n-base-chromium:v2
FROM golang:1.26.10-trixie@sha256:fd9a91f0ece5664556f4851d06dce5e5b505a71166dffd385a03ba9d200b6983 AS build
ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOPROXY=https://proxy.golang.org CGO_ENABLED=0
# v3.11.1. A tag can be moved upstream, a commit cannot, so the fetch is by SHA and asserted.
# The tag is then created LOCALLY on that commit only so `go build` stamps the real version into
# the build info; without it a dirty shallow checkout records a pseudo-version
# (v0.0.0-<date>-<sha>+dirty) that vulnerability scanners read as an ancient release.
ARG NUCLEI_VERSION=v3.11.1
ARG NUCLEI_COMMIT=a8c88feb4a1c8e961b7902534ce3af97e9d524a4
RUN git init -q /src \
    && git -C /src remote add origin https://github.com/projectdiscovery/nuclei.git \
    && git -C /src fetch -q --depth 1 origin "$NUCLEI_COMMIT" \
    && git -C /src checkout -q --detach FETCH_HEAD \
    && test "$(git -C /src rev-parse HEAD)" = "$NUCLEI_COMMIT" \
    && git -C /src tag "$NUCLEI_VERSION"
COPY go.mod go.sum /src/
WORKDIR /src
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go mod download && go mod verify \
    && go build -trimpath -o /out/nuclei ./cmd/nuclei

# Install Nuclei templates at a pinned version.
#
# For nuclei the templates ARE the detection logic, so pinning the binary above while leaving the
# corpus floating pinned the half that matters least. "nuclei -update-templates" baked whichever
# corpus happened to be current on build day and recorded nothing about it, so no two rebuilds of
# this image scanned for quite the same things.
#
# v10.4.7 is the version this image already shipped (confirmed with "nuclei -templates-version"
# against the built image), so this pin reproduces the coverage in use today rather than jumping
# it. The commit is fetched directly and asserted, because a tag can be repointed upstream and a
# commit SHA cannot. The clone happens in this stage so the runtime image needs no git.
#
# The path stays /root/nuclei-templates. server/utils/redirectCompose.go and several other Go
# files address individual directories under it by absolute path, so moving it would break them.
ARG NUCLEI_TEMPLATES_COMMIT=83234ce456da3e90dda86dfbc5e605e64a846df3
RUN git init -q /root/nuclei-templates \
    && git -C /root/nuclei-templates remote add origin https://github.com/projectdiscovery/nuclei-templates.git \
    && git -C /root/nuclei-templates fetch -q --depth 1 origin "$NUCLEI_TEMPLATES_COMMIT" \
    && git -C /root/nuclei-templates checkout -q --detach FETCH_HEAD \
    && test "$(git -C /root/nuclei-templates rev-parse HEAD)" = "$NUCLEI_TEMPLATES_COMMIT" \
    && rm -rf /root/nuclei-templates/.git /root/nuclei-templates/.github
# The screenshot template puts its own User-Agent on every request. A template that changes requests makes
# Nuclei fetch each page itself, not the browser, and then the browser's rules about hosts do nothing: a host
# that a scope rule shuts out was loaded all the same. Without that step the browser loads the page, and the
# server passes the User-Agent (server/utils/nucleiContainer.go).
#
# The first way is still needed for a name that is only on a certificate: Nuclei keeps the browser off a name
# that DNS does not know, but its own client reads HOSTS_PATH. That template is kept outside the collection, so
# that no scan picks it up. There the User-Agent is a variable, set with -V agent=...
#
# Many sign-in pages send the browser on with a script, a second or two after the first page has loaded. The
# image was taken before that and was white. -V settle=... waits that many seconds.
RUN mkdir /root/ars0n-templates && cd /root/nuclei-templates/headless \
    && sed -i -e '/^# digest:/d' -e 's#^  dir: "screenshots"$#&\n  settle: "0"#' \
           -e 's#^      - action: waitload$#&\n\n      - action: sleep\n        args:\n          duration: "{{settle}}"#' screenshot.yaml \
    && grep -q '^  settle: "0"$' screenshot.yaml && grep -q '^          duration: "{{settle}}"$' screenshot.yaml \
    && sed -e 's/^id: screenshot$/id: screenshot-by-name/' \
           -e 's#^          value: "Mozilla/5.0 .*"$#          value: "{{agent}}"#' \
           -e 's#^  dir: "screenshots"$#&\n  agent: "Mozilla/5.0"#' screenshot.yaml > /root/ars0n-templates/screenshot-by-name.yaml \
    && grep -q '^id: screenshot-by-name$' /root/ars0n-templates/screenshot-by-name.yaml \
    && grep -q '^  agent: "Mozilla/5.0"$' /root/ars0n-templates/screenshot-by-name.yaml \
    && grep -q '^          value: "{{agent}}"$' /root/ars0n-templates/screenshot-by-name.yaml \
    && sed -i '/^      - action: setheader$/,/^          value: /d' screenshot.yaml \
    && grep -q '^      - action: navigate$' screenshot.yaml && ! grep -q 'setheader\|User-Agent' screenshot.yaml

# Shared Debian trixie + Chromium base (deduplicates ~350 MB Chromium across katana/nuclei/pphack/tinja
# and already runs trixie-security upgrades, emSign CA checks, chromium-policy.json, and google-chrome symlink).
FROM ${ARS0N_BASE_CHROMIUM}

# HEADLESS MODE MUST NEVER DOWNLOAD A BROWSER AT SCAN TIME.
# Pre-seed go-rod's browser cache path under the non-root user's HOME with a symlink to Debian Chromium.
RUN mkdir -p /home/ars0n/.cache/rod/browser/chromium-1321438 \
    && ln -sf /usr/bin/chromium /home/ars0n/.cache/rod/browser/chromium-1321438/chrome

COPY --from=build /out/nuclei /usr/local/bin/nuclei
COPY --from=build /root/nuclei-templates /opt/nuclei-templates
COPY --from=build /root/ars0n-templates /opt/ars0n-templates

# Preserve /root/nuclei-templates as a symlink to /opt/nuclei-templates (with /root traversable 0755)
# so every existing absolute template path in server/utils continues to resolve under non-root USER ars0n.
RUN chmod 0755 /root && ln -s /opt/nuclei-templates /root/nuclei-templates

# Seed the two config-directory files that -update-templates used to leave behind.
# system-resolvers: without it Nuclei asks public DNS servers in turn, and a host on a private network is then
# skipped without a word. Here and not in the runners, so that every way Nuclei is started has it.
ARG NUCLEI_TEMPLATES_VERSION=v10.4.7
RUN mkdir -p /home/ars0n/.config/nuclei && \
    cp /opt/nuclei-templates/.nuclei-ignore /home/ars0n/.config/nuclei/.nuclei-ignore && \
    printf '{"nuclei-templates-directory":"/opt/nuclei-templates","nuclei-templates-version":"%s"}\n' \
        "${NUCLEI_TEMPLATES_VERSION}" > /home/ars0n/.config/nuclei/.templates-config.json && \
    printf 'disable-update-check: true\nupdate-template-dir: /opt/nuclei-templates\nsystem-resolvers: true\n' \
        > /home/ars0n/.config/nuclei/config.yaml && \
    mkdir -p /app/screenshots /tmp/nuclei-mounts && \
    chown -R 1000:1000 /home/ars0n /app

# Set Chrome path and non-root home/cache for nuclei
ENV CHROME_PATH=/usr/bin/google-chrome \
    HOME=/home/ars0n \
    XDG_CACHE_HOME=/home/ars0n/.cache \
    XDG_CONFIG_HOME=/home/ars0n/.config

WORKDIR /app
USER ars0n

ENTRYPOINT ["sleep", "infinity"]
