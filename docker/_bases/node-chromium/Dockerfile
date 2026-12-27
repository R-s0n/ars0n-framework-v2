# Shared Node 24 + Debian 13 (trixie) + Chromium runtime base for Ars0n Framework v2 Puppeteer
# services (session-keeper, domdig). Collapses duplicate ~350 MB Chromium installs into one shared layer.
# Pinned by multi-arch index digest (linux/amd64 + linux/arm64).
FROM node:24.22.2-trixie-slim@sha256:0820eaa85e07d0490446dd01d14707e17e6108a36988cf374899cd057eb3812d

ARG DEBIAN_FRONTEND=noninteractive

ENV PUPPETEER_SKIP_DOWNLOAD=true \
    PUPPETEER_EXECUTABLE_PATH=/usr/bin/chromium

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
    && chromium --version

# Managed Chromium policy distrusting emSign ECC Root CA - G3 inside Chromium's built-in Chrome Root Store.
COPY chromium-policy.json /etc/chromium/policies/managed/ars0n-distrust-emsign-g3.json

# Built-in node user is UID/GID 1000:1000; pre-create Chromium writable config/cache/NSS dirs.
RUN mkdir -p /home/node/.config /home/node/.cache /home/node/.local/share /home/node/.pki/nssdb \
    && chown -R node:node /home/node
