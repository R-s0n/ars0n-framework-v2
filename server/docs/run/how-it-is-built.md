---
title: How it is built
type: concept
summary: The parts, the networks, and what talks to what.
---

## What it is

Ars0n Framework v2 is a containerized platform made up of a React 19 web interface (`client`), a Go orchestration API (`api`), a PostgreSQL 18.6 database (`db`), a Node.js MCP server (`mcp-server`), an isolated Docker Execution Broker (`docker-broker`), a durable headless Chromium session keeper (`session-keeper`), a deliberately vulnerable canary target (`oracle`), and 50+ isolated security scanner containers.

In total, `docker-compose.yml` defines **59 services** (58 long-running services plus the one-shot `db-init` role provisioner) and **8 named volumes** across **4 isolated Docker networks**.

## Why it matters

Security scanners parse untrusted input from hostile servers on the internet. Putting every scanner, the headless browser, the database, and the Docker socket on one flat network would let a single compromised tool read your API keys or take over your host.

Splitting the stack across four networks and putting a policy-enforcing broker in front of `/var/run/docker.sock` keeps blast radius small without making daily hunting harder.

## How it works in the app

```text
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

### Four networks

| Network | `internal` | Connected services | Purpose |
| --- | --- | --- | --- |
| `edge-net` | `false` | `nginx` (or `caddy` in prod), `client`, `api`, `mcp-server` | Incoming traffic from your browser, Chrome extension, and MCP clients. |
| `control-net` | `true` | `api`, `db`, `docker-broker`, `mcp-server`, `oracle` | Private control plane with no outbound internet route. Shields PostgreSQL and the Docker broker from all scanners and browsers. |
| `scanner-net` | `false` | 50 scanner containers + `oracle` | Outbound scanning against targets and the canary `oracle`, with zero path to `db`, `api`, `docker-broker`, or `mcp-server`. |
| `keeper-egress-net` | `false` | `session-keeper` | Isolated network for headless Chromium. Exchanges desired state and harvested tokens with `api` only through the shared `session_keeper_ipc` volume. |

### Core components

- **Web edge (`nginx` locally, `caddy` in production):** Serves the static React SPA and proxies `/api` to `api` (and `/mcp`, `/sse`, `/oauth/*` to `mcp-server` in production).
- **Go API (`api`):** Enforces Argon2id/Passkey/TOTP auth, per-target RBAC across all 801 route bindings, AES-256-GCM Master KEK encryption, versioned SQL migrations on startup, and scan orchestration. Never mounts `/var/run/docker.sock`.
- **Docker Execution Broker (`docker-broker`):** The only container that mounts `/var/run/docker.sock`. Validates container names, images, and flags against an allowlist and auto-starts stopped scanner containers on demand.
- **Database (`db` + `db-init`):** Digest-pinned PostgreSQL 18.6 (`postgres:18.6-trixie`). On boot, `db-init` provisions two least-privilege roles: `ars0n_app` (used by `api`) and `ars0n_mcp_ro` (read-only allowlisted tables for `mcp-server`).
- **Canary Oracle (`oracle`):** Deliberately vulnerable internal target on `scanner-net` (`http://oracle:8000`) used to verify active vector scanners before accepting clean verdicts.
- **Persistent volumes:** `postgres_data` (database), `api_secrets` (local generated Master KEK), `api_temp` (API scratch files), `ffuf_ipc` (FFUF exchange), `session_keeper_ipc` (keeper state and profiles), `mcp_exports` (MCP export files), plus `caddy_data` and `caddy_config` in production.

## Related pages

- [How scanners are kept apart](../security/how-scanners-are-kept-apart.md)
- [How secrets are stored](../security/how-secrets-are-stored.md)
- [Containers, ports and volumes](../reference/containers-ports-and-volumes.md)
- [Network and firewall](./network-and-firewall.md)
