---
title: Environment variables
type: reference
summary: Name, default and what it changes.
---

## The list

<!-- generated:env-vars -->
Total environment variables declared across the Compose files: **19**.

| Variable | Default | Compose files | What it changes |
| --- | --- | --- | --- |
| `ARS0N_ALLOW_PRIVATE_TARGETS` | `false` | `docker-compose.yml` | Set true to allow targets with a private address. Without it session-keeper refuses them, and on a server install the api too. |
| `ARS0N_ALLOWED_ORIGINS` | None / required when used | `docker-compose.yml` | Extra addresses you open the app with, comma-separated, for example https://ars0n.example.com. Only needed behind your own proxy. |
| `ARS0N_BOOTSTRAP_TOKEN` | None / required when used | `docker-compose.yml` | Setup token for the first account. Choose a long random one. Empty means the api makes one and writes it to its log. |
| `ARS0N_BROKER_TOKEN` | `Set ARS0N_BROKER_TOKEN (min 16 random chars)` | `docker-compose.prod.yml`, `docker-compose.yml` | Secret the api sends to docker-broker. Empty means docker-broker makes a random one on its first start. A server install must set it. |
| `ARS0N_CUSTOM_TOOLS` | `1` | `docker-compose.yml` | Runtime configuration variable read by the Compose stack. |
| `ARS0N_DOMAIN` | `Set ARS0N_DOMAIN to your public FQDN` | `docker-compose.prod.yml` | Public hostname for Caddy TLS certificates in docker-compose.prod.yml. |
| `ARS0N_ENABLE_LOCAL_BURP` | `false` | `docker-compose.prod.yml` | Runtime configuration variable read by the Compose stack. |
| `ARS0N_HTTP_PORT` | `80` | `docker-compose.yml` | Port of the web app on your computer. Set 8080 if port 80 is in use. |
| `ARS0N_IMAGE_TAG` | `latest` | `docker-compose.ghcr.yml` | Version of the ready-made images, for example v2.0.0-beta.1. Empty means latest, which is always the newest version, betas included. |
| `ARS0N_MASTER_KEY` | `Set ARS0N_MASTER_KEY (64 hex chars / 32 bytes)` | `docker-compose.prod.yml`, `docker-compose.yml` | 64-hex-character AES-256-GCM key that encrypts API keys, webhook keys, second-factor secrets and session keeper passwords. Session tokens and recorded logins are not encrypted. |
| `ARS0N_MCP_PORT` | `3001` | `docker-compose.yml` | Port of the MCP server on your computer. Set another one if port 3001 is in use. |
| `ARS0N_PUBLIC_MODE` | `false` | `docker-compose.yml` | Set true for internet-facing deployments to block private/loopback target egress and enforce external master key. |
| `ARS0N_REGISTRY` | `ghcr.io/r-s0n` | `docker-compose.ghcr.yml` | Runtime configuration variable read by the Compose stack. |
| `ARS0N_TOOLS_SUBNET` | None / required when used | `docker-compose.yml` | Runtime configuration variable read by the Compose stack. |
| `COMPOSE_PROJECT_NAME` | None / required when used | `docker-compose.yml` | Set by Docker Compose from the folder name. Do not set it yourself. |
| `DB_APP_PASSWORD` | `ars0n_app_dev` | `docker-compose.prod.yml`, `docker-compose.yml` | Password for the least-privilege ars0n_app PostgreSQL role in production mode. |
| `DB_MCP_RO_PASSWORD` | `ars0n_mcp_ro_dev` | `docker-compose.prod.yml`, `docker-compose.yml` | Password for the read-only ars0n_mcp_ro PostgreSQL role used by the MCP server. |
| `DB_PASSWORD` | `postgres` | `docker-compose.prod.yml`, `docker-compose.yml` | PostgreSQL superuser password for the database container. |
| `MCP_ALLOWED_HOSTS` | `localhost,127.0.0.1,[::1],mcp-server` | `docker-compose.yml` | Comma-separated Host header allowlist guarding the MCP server against DNS rebinding. |
<!-- /generated -->

## Notes

Set production secrets in `.env` or Docker secrets rather than editing `docker-compose.yml` directly.

## Related pages

- [Run it on a server](../run/run-it-on-a-server.md)
- [Harden a server](../security/harden-a-server.md)
