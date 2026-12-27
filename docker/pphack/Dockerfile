# pphack drives headless Chrome to find CLIENT-SIDE prototype pollution, so the browser is the heavy
# dependency rather than the tool. Chromium comes from the distribution rather than a download, so
# the image does not depend on a runtime fetch the way a puppeteer-based tool would.
#
# PINNED, not @latest. The output parser hardcodes pphack's Go struct field names (TargetURL,
# ScanURL, JSEvaluation) because the tool emits untagged JSON, so a field rename upstream would make
# the parser read nothing while the scan still exits 0. @latest already let the shipped binary drift
# to v0.1.5 while the parser's comment still said it was measured on v0.1.4; pinning to what is
# actually installed makes the next move deliberate.
# Verified: the built image's binary reports mod github.com/edoardottt/pphack v0.1.5.
# Do NOT roll back to v0.1.4 without re-checking those three field names.
# Go 1.26.9 on Debian trixie, pinned by multi-arch index digest (linux/amd64 + linux/arm64).
ARG ARS0N_BASE_CHROMIUM=ars0n-base-chromium:v2
FROM golang:1.26.10-trixie@sha256:fd9a91f0ece5664556f4851d06dce5e5b505a71166dffd385a03ba9d200b6983 AS build
# GOTOOLCHAIN=local fails the build instead of downloading a different Go toolchain; -mod=readonly and
# the public proxy keep module resolution to what go.sum and the checksum database already pin.
ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOPROXY=https://proxy.golang.org
# Built from the committed wrapper module in pin/, which requires pphack v0.1.5 plus
# golang.org/x/net v0.60.0; `go install pkg@version` would ignore that override.
# One patch: pphack throws away the error when a page does not load, prints nothing and exits 0, which
# looks exactly like a clean page. The added line prints it. "undefined value" is what a page that
# loaded and was not polluted reports.
COPY pin/ /build/
WORKDIR /build
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    for i in 1 2 3 4 5; do GODEBUG=http2client=0 go mod download && break; [ "$i" = 5 ] && exit 1; echo "retry $i: transient Go module proxy error"; sleep $((i * 5)); done \
    && go mod verify \
    && go mod vendor \
    && sed -i 's|^\(\t*\)resultData, err := Scan(pctx, .*|&\n\1if e := resultData.ScanError; e != "" \&\& !strings.Contains(e, "undefined value") \&\& !strings.Contains(e, "null value") {\n\1\tfmt.Fprintf(os.Stderr, "[page error] %s: %s\\n", targetURL, e)\n\1}|' \
        vendor/github.com/edoardottt/pphack/pkg/scan/runner.go \
    && grep -q 'page error' vendor/github.com/edoardottt/pphack/pkg/scan/runner.go \
    && go build -mod=vendor -trimpath -o /out/pphack github.com/edoardottt/pphack/cmd/pphack

# Shared Debian trixie + Chromium base (deduplicates ~350 MB Chromium across katana/nuclei/pphack/tinja
# and already runs trixie-security upgrades, emSign CA checks, and chromium-policy.json).
FROM ${ARS0N_BASE_CHROMIUM}
COPY --from=build /out/pphack /usr/local/bin/pphack
# pphack's browser library adds --no-sandbox by itself only for root, and pphack has no flag for it.
# As ars0n, Chromium finds no usable sandbox and refuses to start, so no page was ever loaded. The
# library takes the first "chromium" on PATH, which is this wrapper.
RUN printf '%s\n' '#!/bin/sh' 'exec /usr/bin/chromium --no-sandbox "$@"' > /usr/local/bin/chromium \
    && chmod 0755 /usr/local/bin/chromium
ENV CHROME_PATH=/usr/local/bin/chromium
WORKDIR /tmp
ENV HOME=/home/ars0n
USER ars0n
# Build gate, run as the user that scans. Nothing listens on that address, so a browser that started
# reports a refused connection; one that did not start never gets that far.
RUN timeout 120 pphack -u 'http://127.0.0.1:8099/?a=1' -j > /tmp/gate.txt 2>&1; cat /tmp/gate.txt; \
    grep -q 'page error.*ERR_CONNECTION_REFUSED' /tmp/gate.txt && rm -rf /tmp/gate.txt
ENTRYPOINT ["pphack"]
