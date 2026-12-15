# Shared Debian 13 (trixie) slim runtime base for Ars0n Framework v2 services.
# Pinned by multi-arch index digest (linux/amd64 + linux/arm64).
# Centralizes signed trixie-security upgrades, `ca-certificates`, and the emSign ECC Root CA - G3 gate.
FROM debian:trixie-20261005-slim@sha256:a29215f6a35e51e22adffa17f89e9d2ef06214e64a2bad10d765c46aea49f11f

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' ca-certificates)" ge 20250419+deb13u1 \
    && test ! -e /usr/share/ca-certificates/mozilla/emSign_ECC_Root_CA_-_G3.crt \
    && test ! -e /usr/share/ca-certificates/mozilla/Comodo_AAA_Services_root.crt \
    && test -s /etc/ssl/certs/ca-certificates.crt \
    && ! grep -qF 'MIICTjCCAdOgAwIBAgIKPPYHqWhwDtqLhDAKBggqhkjOPQQDAzBrMQswCQYDVQQG' /etc/ssl/certs/ca-certificates.crt \
    && ! ls /usr/share/ca-certificates/mozilla | grep -qiE 'AAA_Certificate|emSign_(ECC_)?Root_(CA|TLS|CS)_.*G3' \
    && groupadd -g 1000 -r ars0n \
    && useradd -u 1000 -g 1000 -r -m -d /home/ars0n -s /usr/sbin/nologin ars0n \
    && mkdir -p /home/ars0n/.config /home/ars0n/.cache \
    && chown -R 1000:1000 /home/ars0n
