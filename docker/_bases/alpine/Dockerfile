# Shared Alpine 3.24 runtime base for Ars0n Framework v2 Go/static services.
# Pinned by multi-arch index digest (linux/amd64 + linux/arm64).
# Centralizes `apk upgrade`, `ca-certificates`, and the emSign ECC Root CA - G3 removal gate
# so downstream Alpine runtime images share one deduplicated base layer.
FROM alpine:3.24.2@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6

RUN for i in 1 2 3 4 5; do \
        apk upgrade --no-cache && apk add --no-cache ca-certificates && break; \
        [ "$i" = 5 ] && exit 1; \
        echo "retry $i: transient apk error"; \
        sleep $((i * 5)); \
    done \
    && test -s /etc/ssl/certs/ca-certificates.crt \
    && ! grep -qF 'MIICTjCCAdOgAwIBAgIKPPYHqWhwDtqLhDAKBggqhkjOPQQDAzBrMQswCQYDVQQG' /etc/ssl/certs/ca-certificates.crt \
    && addgroup -g 1000 -S ars0n \
    && adduser -u 1000 -S -G ars0n -h /home/ars0n ars0n \
    && mkdir -p /home/ars0n/.config /home/ars0n/.cache \
    && chown -R 1000:1000 /home/ars0n
