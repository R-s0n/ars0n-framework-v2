---
title: Harden a server
type: how-to
summary: A checklist for an install on the internet.
---

## Before you start

- Follow [Run it on a server](../run/run-it-on-a-server.md) using `docker-compose.prod.yml` (never expose the local development `docker-compose.yml` directly to the internet).
- Confirm you have `sudo` access on the Linux VPS and access to your cloud provider's firewall/metadata settings.

## Steps

Work through this checklist before pointing an internet-hosted instance at real targets:

### 1. Confirm `docker-compose.prod.yml` protections are active

`docker-compose.prod.yml` turns on these controls automatically:

- **Caddy TLS edge (`caddy/Caddyfile`):** TLS 1.2+/1.3 with automatic Let's Encrypt certificates, HSTS (`max-age=31536000; includeSubDomains`), CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and strict request size caps (`10 MB` globally, `2048 MB` solely for admin `.rs0n` bundle imports).
- **No cleartext host ports:** Disables local `nginx` port `80` and removes the host binding on `mcp-server` (`127.0.0.1:3001`). Only Caddy publishes `80` and `443`.
- **Authenticated remote MCP:** Forces `MCP_REQUIRE_AUTH=true`, sets `MCP_PUBLIC_URL=https://${ARS0N_DOMAIN}`, and locks `MCP_ALLOWED_HOSTS` to `${ARS0N_DOMAIN},mcp-server`.
- **No host-gateway bridge:** Clears `host.docker.internal` from `api` and keeps the local Burp Suite bridge off (`ARS0N_ENABLE_LOCAL_BURP=false`).
- **Fail-closed secrets:** `ARS0N_PUBLIC_MODE=true` refuses startup without strong external `ARS0N_MASTER_KEY`, `ARS0N_BROKER_TOKEN`, and `DB_PASSWORD`.

### 2. Lock down secrets and file permissions

1. Set `chmod 600 .env` so other local users cannot read database passwords or `ARS0N_MASTER_KEY`.
2. Store an encrypted offline copy of `ARS0N_MASTER_KEY` (or mount it read-only via `/run/secrets/ars0n_master_key`).
3. Ensure `./wordlists` is owned by UID `1000:1000`.

### 3. Enforce second-factor authentication for every operator

1. Enroll a Passkey (WebAuthn) or TOTP authenticator on your admin account right after `/setup`.
2. Require any invited teammate (`member` or `admin`) to enroll MFA and keep sensitive targets set to `restricted` visibility.

### 4. Install the scanner egress firewall and IMDSv2 hop limit

1. Install the persistent `DOCKER-USER` / `ARS0N-EGRESS` firewall rules on the VPS:

```bash
chmod +x scripts/setup-egress-firewall.sh
sudo ./scripts/setup-egress-firewall.sh --install-systemd
```

2. On AWS EC2, enforce IMDSv2 with `HttpPutResponseHopLimit=1`.
3. In your cloud security group, allow inbound TCP `80`, TCP `443`, and UDP `443` only (plus SSH restricted to your IP or VPN).

### 5. Set mandatory scope rules and bug bounty headers

Because a VPS has fast public egress, configure program scope rules and required attribution headers in **Settings > Custom HTTP** before launching automated scans.

## Check that it worked

```bash
sudo ./scripts/setup-egress-firewall.sh --check
node scripts/doctor.mjs
curl -sSI https://your-domain.example/api/version
```

Confirm HTTPS responds with HSTS and security headers, `node scripts/doctor.mjs` reports `[PASS]` for `Scanner Egress Firewall`, and ports `3001`, `5432`, `8443`, and `23750` are unreachable from outside the VPS.

## If something goes wrong

- **`doctor.mjs` warns `ARS0N-EGRESS` is missing:** Re-run `sudo ./scripts/setup-egress-firewall.sh --install-systemd` and verify `iptables` is installed.
- **Unauthenticated MCP probes return something other than `401`:** Verify you started Compose with `-f docker-compose.prod.yml` included.

## Related pages

- [Run it on a server](../run/run-it-on-a-server.md)
- [Network and firewall](../run/network-and-firewall.md)
- [How secrets are stored](./how-secrets-are-stored.md)
- [Check what you downloaded](./check-what-you-downloaded.md)
