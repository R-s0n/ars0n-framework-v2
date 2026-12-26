---
title: Install
type: how-to
summary: Windows, macOS and Linux, with ready-made images or from source.
---

## Before you start

- Make sure Docker Engine (with Docker Compose v2, `docker compose`) and Git are installed and running. See [What you need](./what-you-need.md).
- Confirm you have at least 15 GB of free disk space (25 GB+ recommended) and 8 GB of RAM allocated to Docker.
- Check that port `80` is not in use by another local web server.

## Steps

### Option A: Fast install with ready-made GHCR images (recommended)

For published `v2.x` releases (`linux/amd64` and `linux/arm64`), pull the signed prebuilt images instead of compiling every container locally. This usually finishes in 2 to 5 minutes.

1. Clone the repository and enter the directory:

```bash
git clone https://github.com/R-s0n/ars0n-framework-v2.git
cd ars0n-framework-v2
```

2. Pull the prebuilt images and start the stack:

```tabs:os
=== Windows
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml pull
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml up -d
=== macOS and Linux
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml pull
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml up -d
```

To pin a specific release tag (for example `v2.0.0-rc.1`), set `ARS0N_IMAGE_TAG=v2.0.0-rc.1` before running `pull` and `up`.

If your computer has 8 GB of RAM or less, add `-f docker-compose.profiles.yml` so only core services stay running until you need a scanner. See [Use less memory](../run/use-less-memory.md).

### Option B: Build from source

Use this option if you want to build every image locally or you are testing an unreleased branch.

> [!WARNING]
> **Never run `docker compose up -d --build`.** Building all 57 images in parallel causes Docker 29 containerd snapshot races (`image "...": already exists` or `parent snapshot does not exist`) and BuildKit timeouts. Always use `build.ps1` or `build.sh`, which build the 5 shared base images first and then each service one at a time.

1. Clone the repository and enter the directory:

```bash
git clone https://github.com/R-s0n/ars0n-framework-v2.git
cd ars0n-framework-v2
```

2. Run the sequential build script for your operating system:

```tabs:os
=== Windows
powershell -ExecutionPolicy Bypass -File build.ps1
=== macOS and Linux
chmod +x build.sh
./build.sh
```

A cold build takes 25 to 45 minutes. Subsequent rebuilds reuse cached layers and finish much faster.

## Check that it worked

1. Wait 15 to 30 seconds for PostgreSQL 18.6 and the API to pass their health checks, then run the environment doctor:

```bash
node scripts/doctor.mjs
```

2. Confirm the API answers:

```bash
curl -sS http://localhost/api/version
```

3. Open `http://localhost/setup` in your browser. You should see the first-run account setup screen. Continue with [Create your account](./create-your-account.md).

## If something goes wrong

- **`image "...": already exists` or `parent snapshot does not exist`:** You ran a parallel Compose build. Switch to `build.ps1` or `build.sh`.
- **`429 toomanyrequests`:** Docker Hub rate-limited anonymous pulls. Run `docker login` and retry, or switch to Option A (`docker-compose.ghcr.yml`).
- **`port is already allocated`:** Another program is listening on port `80`. Stop it or remap `nginx` in a local override file.
- See [Install and build](../fix/install-and-build.md) and [Find your error message](../fix/find-your-error-message.md) for more fixes.

## Related pages

- [Create your account](./create-your-account.md)
- [Use less memory](../run/use-less-memory.md)
- [Run it on a server](../run/run-it-on-a-server.md)
- [Run the doctor](../fix/run-the-doctor.md)
