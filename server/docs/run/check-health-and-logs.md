---
title: Check health and logs
type: how-to
summary: The doctor script, container state and logs.
---

## Before you start

- Open a terminal in the folder where you installed `ars0n-framework-v2`.
- Make sure Docker Engine is running.

## Steps

### 1. Run the environment doctor

Run the built-in pre-flight and health checker:

```bash
node scripts/doctor.mjs
```

It checks host RAM, free disk space, Docker CLI and Compose v2, Docker daemon connectivity, the PostgreSQL 18.x pin in `docker-compose.yml`, ports `80` and `3001`, `ars0n-framework-v2-db-init-1` exit status, running container counts, and (on Linux with `ARS0N_PUBLIC_MODE=true`) the `ARS0N-EGRESS` firewall chain.

### 2. Check HTTP health and version endpoints

```bash
# Local install
curl -sS http://localhost/api/version
curl -sS http://127.0.0.1:3001/health

# Server install
curl -sS https://your-domain.example/api/version
```

The API also exposes `/healthz` (liveness) and `/readyz` (database readiness) internally on `api:8443`, and `mcp-server` reports its live version, enabled transports, and registered tool count (`163`) on `/health`.

### 3. Inspect container state

```bash
docker ps -a --filter name=ars0n-framework-v2- --format "table {{.Names}}\t{{.Status}}"
```

Note that `ars0n-framework-v2-db-init-1` is a one-shot role provisioner and should show `Exited (0)`. Stopped scanner containers under a lightweight profile are normal and auto-start on demand via `docker-broker`.

### 4. Read logs for the core services

```bash
# Go API (auth, migrations, scan orchestration, errors)
docker logs --tail 100 ars0n-framework-v2-api-1

# PostgreSQL 18.6
docker logs --tail 100 ars0n-framework-v2-db-1

# Docker Execution Broker (scanner starts and policy rejections)
docker logs --tail 100 ars0n-framework-v2-docker-broker-1

# MCP Server (AI client auth, OAuth, tool errors)
docker logs --tail 100 ars0n-framework-v2-mcp-server-1

# Session Keeper (headless Chromium refreshes and parking reasons)
docker logs --tail 100 ars0n-framework-v2-session-keeper-1
```

Add `-f` to any `docker logs` command to stream live output while reproducing a problem.

## Check that it worked

- `node scripts/doctor.mjs` exits `0` with `0 failure(s)`.
- `/api/version` and `/health` return matching version strings matching the root `VERSION` file.
- `api`, `db`, `docker-broker`, `client`, `mcp-server`, `session-keeper`, `oracle`, and `nginx` (or `caddy`) are all `Up` and healthy.

## If something goes wrong

- **`db-init` exited non-zero:** Check `docker logs ars0n-framework-v2-db-init-1` for password or permission errors, then re-run `docker compose up -d db-init`.
- **`api` restarts in a loop:** Read `docker logs ars0n-framework-v2-api-1` for missing production secrets, failed migrations, or database connectivity errors.
- See [Run the doctor](../fix/run-the-doctor.md) and [Find your error message](../fix/find-your-error-message.md).

## Related pages

- [Run the doctor](../fix/run-the-doctor.md)
- [Find your error message](../fix/find-your-error-message.md)
- [How it is built](./how-it-is-built.md)
- [Report a bug](../fix/report-a-bug.md)
