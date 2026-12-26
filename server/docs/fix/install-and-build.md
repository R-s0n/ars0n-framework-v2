---
title: Install and build
type: troubleshooting
summary: Docker, disk space, memory and ports.
---

## What you see

Docker fails while building or starting Ars0n Framework v2, containers exit immediately, or `http://localhost` does not respond.

## Why it happens

The five most common causes are running parallel Compose builds (`docker compose up --build`), missing Docker Compose v2, Docker Hub anonymous pull rate limits, port `80` conflict, or low Docker memory and disk space.

## Fix

### `image "...": already exists`, `parent snapshot does not exist`, or `context deadline exceeded`

Do **not** run `docker compose up -d --build`. Parallel builds race on Docker 29's containerd image store. Use the sequential build script or prebuilt GHCR images instead:

```tabs:os
=== Windows
powershell -ExecutionPolicy Bypass -File build.ps1
=== macOS and Linux
chmod +x build.sh
./build.sh
=== Ready-made images (GHCR)
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml pull
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml up -d
```

### `429 toomanyrequests` (Docker Hub rate limit)

Sign in with a free Docker Hub account and re-run the build script, or pull prebuilt images from GHCR (`docker-compose.ghcr.yml`):

```bash
docker login
```

### `port is already allocated` on port `80`

Another local web server (IIS, Apache, nginx, or another container) is already listening on port `80`. Stop that service, or create a `docker-compose.override.yml` remapping `nginx` to another port such as `"8080:80"`.

### `docker-compose: command not found` or Compose v1 errors

Install Docker Desktop (Windows/macOS) or Docker Engine with `docker-compose-plugin` (Linux). Ars0n Framework v2 requires Compose v2 (`docker compose`, with a space).

### Low RAM or containers killed by OOM

Allocate at least 8 GB of RAM in Docker Desktop, or start only the core stack and let `docker-broker` start scanner containers on demand. See [Use less memory](../run/use-less-memory.md).

### `connection refused` right after startup

PostgreSQL 18.6 takes 15 to 30 seconds on first boot to initialize the database and run `db-init`. Wait 30 seconds, reload the page, and check `docker logs ars0n-framework-v2-db-1` if it still fails.

## Still stuck

- Run `node scripts/doctor.mjs` to check RAM, disk space, Docker daemon, and container status. See [Run the doctor](./run-the-doctor.md).
- Paste any exact error text into [Find your error message](./find-your-error-message.md), or ask in [GitHub Discussions](https://github.com/R-s0n/ars0n-framework-v2/discussions).
