# Shared Python 3.11 + Debian 13 (trixie) slim base for Ars0n Framework v2 Python tools.
# Collapses 26 redundant `apt-get upgrade` + `ca-certificates` / `liblzma5` security upgrade layers
# into a single shared base image.
# Pinned by multi-arch index digest (linux/amd64 + linux/arm64).
FROM python:3.11.17-slim-trixie@sha256:0dd364ba7e10242f07755449e3a3d0e35f9efd987952737b90def6709ab0c5ce

ARG DEBIAN_FRONTEND=noninteractive

# Pull DSA-6572-1 (ca-certificates >= 20250419+deb13u1 dropping emSign ECC Root CA - G3 and Comodo AAA),
# DSA-6549-1 (liblzma5 >= 5.8.1-1+deb13u2), and git once for all 26 downstream Python tool containers.
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' ca-certificates)" ge 20250419+deb13u1 \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' liblzma5)" ge 5.8.1-1+deb13u2 \
    && test ! -e /usr/share/ca-certificates/mozilla/emSign_ECC_Root_CA_-_G3.crt \
    && test ! -e /usr/share/ca-certificates/mozilla/Comodo_AAA_Services_root.crt \
    && ! ls /etc/ssl/certs | grep -q 'emSign_ECC_Root_CA_-_G3' \
    && test -s /etc/ssl/certs/ca-certificates.crt \
    && ! grep -qF 'MIICTjCCAdOgAwIBAgIKPPYHqWhwDtqLhDAKBggqhkjOPQQDAzBrMQswCQYDVQQG' /etc/ssl/certs/ca-certificates.crt \
    && groupadd -g 1000 -r ars0n \
    && useradd -u 1000 -g 1000 -r -m -d /home/ars0n -s /usr/sbin/nologin ars0n \
    && mkdir -p /home/ars0n/.config /home/ars0n/.cache /home/ars0n/.local/share /home/ars0n/.pki/nssdb \
    && chown -R 1000:1000 /home/ars0n

ENV PYTHONDONTWRITEBYTECODE=1
