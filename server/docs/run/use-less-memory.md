---
title: Use less memory
type: how-to
summary: Start only the parts you need.
---

## Before you start

- Make sure you have already pulled the prebuilt images (`docker-compose.ghcr.yml`) or built them with `build.ps1` / `build.sh`.
- Know that `docker-broker` automatically starts any allowlisted scanner container on demand when you launch that tool, as long as its image exists locally. Leaving unused scanners stopped saves gigabytes of idle RAM without breaking any workflow.

## Steps

Combine `docker-compose.yml` with `docker-compose.profiles.yml` and pick the profile that fits your machine:

### Core only (8 containers, lowest memory)

Runs only the web UI, Go API, PostgreSQL 18.6, MCP server, Docker broker, session keeper, canary oracle, and `nginx` (plus one-shot `db-init`):

```bash
docker compose -f docker-compose.yml -f docker-compose.profiles.yml up -d
```

### Core + Recon scanners (Company and Wildcard workflows, crawling, fuzzing)

Adds `subfinder`, `httpx`, `nuclei`, `katana`, `ffuf`, `waf-probe`, `gospider`, `gau`, `waybackurls`, `linkfinder`, `arjun`, `x8`, `dnsx`, `cloud_enum`, `metabigor`, `cewl`, `shuffledns`, `assetfinder`, `github-recon`, and `subdomainizer`:

```bash
docker compose -f docker-compose.yml -f docker-compose.profiles.yml --profile recon up -d
```

### Core + Active Vector scanners (URL attack steps)

Adds `dalfox`, `domdig`, `xssfuzz`, `sqlmap`, `ghauri`, `sqlidetector`, `commix`, `sstimap`, `tinja`, `lfimap`, `lfihunt`, `recollapse`, `ssrfmap`, `wcvs`, `cacheboom`, `smugglex`, `http2smugl`, `nomore403`, `forbidden`, `graphql-cop`, `clairvoyance`, `graphw00f`, `snallygaster`, `mantra`, `trufflehog`, `git-dumper`, `gittools`, `upload-bypass`, `jwt-tool`, and `pphack`:

```bash
docker compose -f docker-compose.yml -f docker-compose.profiles.yml --profile vectors up -d
```

### Full stack (all services)

```bash
docker compose -f docker-compose.yml -f docker-compose.profiles.yml --profile full up -d
```

You can combine `docker-compose.profiles.yml` with `-f docker-compose.ghcr.yml` (for prebuilt pulls) and `-f docker-compose.prod.yml` (for a VPS).

### Also tune Docker Desktop RAM (Windows and macOS)

If you are on an 8 GB laptop, allocate at least 4 to 6 GB to Docker Desktop (8 GB+ if you have 16 GB host RAM) and stop unused containers after finishing a heavy vector scan.

## Check that it worked

1. Check running container count and memory footprint:

```bash
docker ps --filter name=ars0n-framework-v2- --format "table {{.Names}}\t{{.Status}}"
docker stats --no-stream
```

2. Run `node scripts/doctor.mjs`. You will see a notice showing how many containers are running out of the total, reminding you that stopped scanners start automatically via `docker-broker` on demand.

## If something goes wrong

- **Tool fails to start on demand:** The scanner image was never pulled or built on this host. Pull it with `docker compose -f docker-compose.yml -f docker-compose.ghcr.yml pull <service>` or build that single service with `docker compose build <service>`.
- **Browser-heavy tools (`domdig`, `session-keeper`, screenshots) crash with OOM:** Close other heavy scans running at the same time or increase Docker memory allocation.

## Related pages

- [What you need](../start/what-you-need.md)
- [Containers, ports and volumes](../reference/containers-ports-and-volumes.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)
- [Install and build](../fix/install-and-build.md)
