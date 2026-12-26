# Architecture Guide

Ars0n Framework v2 is a self-hosted bug bounty reconnaissance and vulnerability assessment platform built around isolated Docker containers, a Go orchestration API, a React SPA, a PostgreSQL 18.6 datastore, a durable headless Chromium session keeper, a Chrome extension, and a 161-tool Model Context Protocol (MCP) server.

This document explains how the system is structured, how containers are segmented across Docker networks, and how security boundaries are enforced in v2.0.

## High-Level Topology

```
Browser / Chrome Extension / MCP Client
            |
            v
   [ nginx (dev) or Caddy TLS (prod) ]  <-- edge-net (only public entry point)
            |
    +-------+---------------+
    |                       |
    v                       v
[ client (React) ]     [ api (Go) ] <------> [ mcp-server (Node) ]
                            |                        |
                    control-net (internal: true)     |
               +------------+------------+-----------+
               |            |            |
               v            v            v
        [ db (PG 18.6) ] [ docker-broker ] [ oracle (canary) ]
                               |
                        /var/run/docker.sock
                               |
            +------------------+------------------+
            |                                     |
            v                                     v
   [ 50 Scanner Containers ]            [ session-keeper ]
         (scanner-net)                   (keeper-egress-net)
```

## Four-Network Segmentation

`docker-compose.yml` defines four separate Docker bridge networks so compromised scanner tools or browser sessions cannot reach the database, the API secrets, or the Docker socket:

| Network | `internal` | Connected Services | Purpose |
| --- | --- | --- | --- |
| `edge-net` | `false` | `nginx` (or `caddy` in prod), `client`, `api`, `mcp-server` | Ingress routing from browser, extension, and remote MCP clients. |
| `control-net` | `true` | `api`, `db`, `docker-broker`, `mcp-server`, `oracle` | Private control plane with no direct outbound internet route. Shields PostgreSQL and the Docker Execution Broker from all scanners and browsers. |
| `scanner-net` | `false` | 50 scanner tool containers + `oracle` | Outbound target scanning. Scanners can reach the internet and the deliberately vulnerable `oracle` canary, but cannot reach `db`, `api`, `docker-broker`, or `mcp-server`. |
| `keeper-egress-net` | `false` | `session-keeper` | Isolated egress network for the durable headless Chromium browser. `session-keeper` exchanges desired state and harvested tokens with `api` only through the shared `session_keeper_ipc` volume (`/run/session-keeper`). |

## Docker Execution Broker

In v1 and early v2 betas, the Go `api` container mounted `/var/run/docker.sock` directly. In v2.0, **only `docker-broker` mounts `/var/run/docker.sock`**:

1. `docker-broker` (`docker/docker-broker`) lives exclusively on `control-net` (`internal: true`) and listens on `http://docker-broker:23750`.
2. Every request from `api` authenticates with a shared `ARS0N_BROKER_TOKEN` (`X-Broker-Token` header).
3. Inside `api`, a small `docker` shim binary translates internal `docker exec`, `docker run`, `docker cp`, `docker ps`, and `docker inspect` invocations into HTTP calls to `docker-broker`.
4. `docker-broker` validates every command against a strict policy engine (`docker/docker-broker/policy.go`):
   - Only allowlisted Ars0n scanner container names and allowlisted scanner images may be targeted.
   - Dangerous flags (`--privileged`, `--cap-add`, `--pid=host`, `--net=host`, `--userns`, `--device`, arbitrary bind mounts, and non-scanner networks) are rejected.
   - If a scanner container is stopped (for example when using `docker-compose.profiles.yml` or after a manual stop), `docker-broker` automatically starts the allowlisted container via the Docker Engine API (`ensureScannerContainerRunning`) before running `exec`.
5. `scripts/supply-chain/release-audit.mjs` and CI assert that `docker-broker` is the single service in `docker-compose.yml` mounting `/var/run/docker.sock`.

## Authentication, RBAC, and Encryption Vault

Ars0n Framework v2 runs the exact same authentication stack whether hosted locally on `http://localhost` or exposed over HTTPS on a VPS:

- **First-run fail-closed setup (`/setup`):** When the `users` table is empty, `api` generates a random 32-byte bootstrap token (or reads `ARS0N_BOOTSTRAP_TOKEN`) and prints it once to stdout. Creating the initial admin account at `/setup` requires that token and immediately disables `/setup` once a user exists.
- **Credentials and MFA:** Passwords are hashed with Argon2id. Accounts support WebAuthn Passkeys (`ARS0N_RP_ID` controls the Relying Party ID) and TOTP authenticator apps with encrypted secrets and recovery codes.
- **Multi-user RBAC and per-target ACLs:** Admins can generate single-use invite links for collaborators. Every scope target has a creator (`created_by`), visibility mode (`private`, `team`, or `shared`), and per-user ACL grants (`viewer`, `editor`, `owner`). Admins can manage system settings, API keys, and override target ACLs.
- **Sessions and CSRF:** Authenticated sessions use HttpOnly, SameSite cookies (`__Host-ars0n_session` in `ARS0N_PUBLIC_MODE=true`, `ars0n_session` on local HTTP) paired with a double-submit CSRF cookie (`ars0n_csrf`) and strict `Origin` validation (`ARS0N_ALLOWED_ORIGINS`).
- **Master KEK Vault (`server/utils/cryptoVault.go`):** Sensitive database columns (third-party recon API keys, AI provider keys, OOB webhook secrets, TOTP secrets, auth credentials, session tokens) are encrypted with AES-256-GCM using a 32-byte Master Key Encryption Key (KEK).
  - In local mode, if neither `/run/secrets/ars0n_master_key` (`ARS0N_MASTER_KEY_FILE`) nor `ARS0N_MASTER_KEY` is provided, `api` generates a local key at `/app/temp/.ars0n_master_key`, kept in the `api_secrets` Docker volume, and logs a warning.
  - In `ARS0N_PUBLIC_MODE=true`, startup **refuses to proceed** without an external 32-byte Master KEK, a strong `DB_PASSWORD`, and a strong `ARS0N_BROKER_TOKEN`.

## Canary Oracle (`oracle`)

Every active vulnerability vector scanner also runs against the built-in `oracle` container (`http://oracle:8000`, reachable only from `scanner-net` and `control-net`, never published to the host). Because `oracle` is deliberately vulnerable to the tested classes, the framework can tell the difference between a genuinely clean target and a broken/misconfigured scanner: if a tool fails to detect the canary, its clean verdict on the real target is withheld.

## Database and Migrations

- **PostgreSQL 18.6 (`postgres:18.6-trixie`):** Digest-pinned in `docker-compose.yml` with tuned `shared_buffers`, `work_mem`, `effective_cache_size`, `max_connections=200`, and `idle_in_transaction_session_timeout=60000`.
- **Schema migrations:** Managed automatically on `api` startup via a versioned migration engine (`schema_migrations` table + advisory lock).
- **Persistent volumes:**
  - `postgres_data`: PostgreSQL data directory (`/var/lib/postgresql`).
  - `temp_data`: Shared scratch directory for scanner artifacts (`/tmp`).
  - `session_keeper_ipc`: Dedicated volume for `api` <-> `session-keeper` IPC (`/run/session-keeper`).
  - `mcp_exports`: Export directory for MCP tool outputs (`/app/exports`).

## Frontend SPA (`client`)

The React 19 + Vite frontend compiles into a static bundle served by a non-root `nginx` container on `edge-net`:
- Lazy-loaded modal components and attack-vector catalog chunks keep the initial bundle compact.
- Semantic CSS design tokens (`client/src/styles/tokens.css`) enforce consistent dark-mode contrast and legibility across all views.
- All API calls pass through `client/src/utils/apiClient.js`, which attaches CSRF tokens, handles `401` session expiry cleanly, and surfaces errors through the shared toast notification system.

## Supply-Chain Hardening

Every Dockerfile in the repository (62/62, including the 5 shared internal bases under `docker/_bases/`) pins external base images by immutable `@sha256:` digest, rejects piped `curl | sh` installers, removes the untrusted `emSign ECC Root CA - G3` certificate, and runs under `cap_drop: [ALL]`, `no-new-privileges:true`, and explicit `pids_limit`. All GitHub Actions workflows pin actions to 40-character commit SHAs. Run `node scripts/supply-chain/release-audit.mjs` locally at any time to verify all invariants.
