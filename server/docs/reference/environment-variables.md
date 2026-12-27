---
title: Environment variables
type: reference
summary: Name, default and what it changes.
---

## The list

<!-- generated:env-vars -->
Total environment variables declared across the Compose files: **13**.

| Variable | Default | Compose files | What it changes |
| --- | --- | --- | --- |
| `ARS0N_ALLOW_PRIVATE_TARGETS` | `false` | `docker-compose.yml` | Runtime configuration variable read by the Compose stack. |
| `ARS0N_BROKER_TOKEN` | `ars0n-local-dev-broker-token-change-in-prod` | `docker-compose.prod.yml`, `docker-compose.yml` | Shared secret authenticating the Go API to the isolated docker-broker container. |
| `ARS0N_DOMAIN` | `Set ARS0N_DOMAIN to your public FQDN` | `docker-compose.prod.yml` | Public hostname for Caddy TLS certificates in docker-compose.prod.yml. |
| `ARS0N_ENABLE_LOCAL_BURP` | `false` | `docker-compose.prod.yml` | Runtime configuration variable read by the Compose stack. |
| `ARS0N_IMAGE_TAG` | `latest` | `docker-compose.ghcr.yml` | Runtime configuration variable read by the Compose stack. |
| `ARS0N_MASTER_KEY` | `Set ARS0N_MASTER_KEY (64 hex chars / 32 bytes)` | `docker-compose.prod.yml` | 64-hex-character AES-256-GCM key encrypting API keys, tokens, and session credentials. |
| `ARS0N_PUBLIC_MODE` | `false` | `docker-compose.yml` | Set true for internet-facing deployments to block private/loopback target egress and enforce external master key. |
| `ARS0N_REGISTRY` | `ghcr.io/r-s0n` | `docker-compose.ghcr.yml` | Runtime configuration variable read by the Compose stack. |
| `DB_APP_PASSWORD` | `ars0n_app_dev` | `docker-compose.prod.yml`, `docker-compose.yml` | Password for the least-privilege ars0n_app PostgreSQL role in production mode. |
| `DB_MCP_RO_PASSWORD` | `ars0n_mcp_ro_dev` | `docker-compose.prod.yml`, `docker-compose.yml` | Password for the read-only ars0n_mcp_ro PostgreSQL role used by the MCP server. |
| `DB_PASSWORD` | `postgres` | `docker-compose.prod.yml`, `docker-compose.yml` | PostgreSQL superuser password for the database container. |
| `DOCKER_SOCK_GID` | `0` | `docker-compose.yml` | Runtime configuration variable read by the Compose stack. |
| `MCP_ALLOWED_HOSTS` | `localhost,127.0.0.1,[::1],mcp-server` | `docker-compose.yml` | Comma-separated Host header allowlist guarding the MCP server against DNS rebinding. |
<!-- /generated -->

## Notes

Set production secrets in `.env` or Docker secrets rather than editing `docker-compose.yml` directly.

## Related pages

- [Run it on a server](../run/run-it-on-a-server.md)
- [Harden a server](../security/harden-a-server.md)
