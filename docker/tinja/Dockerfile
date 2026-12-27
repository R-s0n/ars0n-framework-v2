# Go 1.26.9 on Debian trixie, pinned by multi-arch index digest (linux/amd64 + linux/arm64).
ARG ARS0N_BASE_CHROMIUM=ars0n-base-chromium:v2
FROM golang:1.26.10-trixie@sha256:fd9a91f0ece5664556f4851d06dce5e5b505a71166dffd385a03ba9d200b6983 AS build
# GOTOOLCHAIN=local fails the build instead of downloading a different Go toolchain; -mod=readonly and
# the public proxy keep module resolution to what go.sum and the checksum database already pin.
ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOPROXY=https://proxy.golang.org
# Pinned to a commit on Hackmanit/TInjA main (repository id 691006749), fetched by SHA and checked so a
# moved branch, a re-registered repository or a lookalike commit fails the build.
RUN git init /src && cd /src \
    && git remote add origin https://github.com/Hackmanit/TInjA.git \
    && git fetch --depth 1 origin 507d903e1bb27073418daea4b1aec146b8775f48 \
    && git checkout --detach FETCH_HEAD \
    && test "$(git rev-parse HEAD)" = 507d903e1bb27073418daea4b1aec146b8775f48
WORKDIR /src
# The committed go.mod/go.sum in pin/ replace the upstream ones (go-viper/mapstructure/v2 v2.4.0,
# golang.org/x/net v0.60.0, x/sys v0.48.0, x/text v0.42.0; "go 1.26.0" with no toolchain line, so no
# toolchain download). rodbin.go points rod at the distro chromium; see the comment in that file.
COPY pin/go.mod pin/go.sum rodbin.go ./
# --csti opened the browser only for input that came back unchanged. A page that encodes HTML, as most do,
# was never opened, so its AngularJS injection was called clean. The browser also takes any certificate now,
# as TInjA does. Fails if a change did not apply.
RUN sed -i -e 's/if polytype != BACKSLASHED && response == respUnmodified && config.CSTI/if encoded, _ := isEncoded(response, polyglot); polytype != BACKSLASHED \&\& (response == respUnmodified || encoded) \&\& config.CSTI/' \
        -e 's/rodBrowser.MustConnect().MustPage(url)/rodBrowser.MustConnect().MustIgnoreCertErrors(true).MustPage(url)/' pkg/analyze.go \
    && grep -q 'respUnmodified || encoded) && config.CSTI' pkg/analyze.go \
    && grep -q 'MustIgnoreCertErrors(true).MustPage(url)' pkg/analyze.go
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    for i in 1 2 3 4 5; do GODEBUG=http2client=0 go mod download && break; [ "$i" = 5 ] && exit 1; echo "retry $i: transient Go module proxy error"; sleep $((i * 5)); done \
    && go mod verify \
    && go build -trimpath -o /out/tinja .

# Shared Debian trixie + Chromium base (deduplicates ~350 MB Chromium across katana/nuclei/pphack/tinja
# and already runs trixie-security upgrades, emSign CA checks, and chromium-policy.json).
FROM ${ARS0N_BASE_CHROMIUM}
COPY --from=build /out/tinja /usr/local/bin/tinja
RUN tinja --help > /dev/null
ENV HOME=/home/ars0n
USER ars0n
ENTRYPOINT ["tinja"]
