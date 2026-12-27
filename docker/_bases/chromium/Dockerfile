# Shared Debian 13 (trixie) + Chromium runtime base for Ars0n Framework v2 headless Go scanners
# (katana, nuclei, pphack, tinja). Collapses 4 separate ~350 MB Chromium installs into one shared layer.
# Pinned by multi-arch index digest (linux/amd64 + linux/arm64).
FROM debian:trixie-20261005-slim@sha256:a29215f6a35e51e22adffa17f89e9d2ef06214e64a2bad10d765c46aea49f11f

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends ca-certificates chromium fonts-liberation \
    && rm -rf /var/lib/apt/lists/* \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' ca-certificates)" ge 20250419+deb13u1 \
    && test -x /usr/bin/chromium \
    && test ! -e /usr/share/ca-certificates/mozilla/emSign_ECC_Root_CA_-_G3.crt \
    && test ! -e /usr/share/ca-certificates/mozilla/Comodo_AAA_Services_root.crt \
    && test -s /etc/ssl/certs/ca-certificates.crt \
    && ! grep -qF 'MIICTjCCAdOgAwIBAgIKPPYHqWhwDtqLhDAKBggqhkjOPQQDAzBrMQswCQYDVQQG' /etc/ssl/certs/ca-certificates.crt \
    && ! ls /usr/share/ca-certificates/mozilla | grep -qiE 'AAA_Certificate|emSign_(ECC_)?Root_(CA|TLS|CS)_.*G3' \
    && ln -sf /usr/bin/chromium /usr/bin/google-chrome \
    && ln -sf /usr/bin/chromium /usr/bin/chromium-browser \
    && chromium --version && chromium-browser --version && google-chrome --version

# Managed Chromium policy distrusting emSign ECC Root CA - G3 inside Chromium's built-in Chrome Root Store.
# Byte-identical to docker/session-keeper/chromium-policy.json.
COPY chromium-policy.json /etc/chromium/policies/managed/ars0n-distrust-emsign-g3.json

RUN groupadd -g 1000 -r ars0n \
    && useradd -u 1000 -g 1000 -r -m -d /home/ars0n -s /usr/sbin/nologin ars0n \
    && mkdir -p /home/ars0n/.config /home/ars0n/.cache /home/ars0n/.local/share /home/ars0n/.pki/nssdb \
    && chown -R 1000:1000 /home/ars0n
