---
title: Use less memory
type: how-to
summary: Start only the parts you need.
---

## Before you start

- Make sure you have already pulled the prebuilt images (`docker-compose.ghcr.yml`) or built them with `build.ps1` / `build.sh`.
- Know that `docker-broker` automatically starts any allowlisted scanner container on demand when you launch that tool, as long as its image exists locally. Leaving unused scanners stopped saves gigabytes of idle RAM without breaking any workflow.

## Steps

### 1. Tell Compose to use the profiles

Put these two lines in the file `.env` in the folder of the framework. Create the file if it is not there. If it has a `COMPOSE_FILE` line already, add `docker-compose.profiles.yml` to that line instead.

```text
COMPOSE_PATH_SEPARATOR=,
COMPOSE_FILE=docker-compose.yml,docker-compose.profiles.yml
```

With ready-made images, use `COMPOSE_FILE=docker-compose.yml,docker-compose.ghcr.yml,docker-compose.profiles.yml`. If you have your own `docker-compose.override.yml`, add it to the end of the line.

### 2. Start only the core (8 containers, lowest memory)

```bash
docker compose --profile full stop
docker compose --profile full up --no-start
docker compose up -d
```

The first line stops what runs now. The second one creates every scanner without starting it, because `docker-broker` can start a scanner but cannot create one. The third one starts the web UI, Go API, PostgreSQL 18.6, MCP server, Docker broker, session keeper, canary oracle and `nginx`. It also runs `db-init` once.

### 3. Keep more scanners running if you like

A scanner that already runs starts its work a little faster. Each line below also starts a group of scanners.

**Recon scanners** for the Company and Wildcard workflows, crawling and fuzzing: `subfinder`, `httpx`, `nuclei`, `katana`, `ffuf`, `waf-probe`, `gospider`, `gau`, `waybackurls`, `linkfinder`, `arjun`, `x8`, `dnsx`, `cloud_enum`, `metabigor`, `cewl`, `shuffledns`, `assetfinder`, `github-recon`, and `subdomainizer`.

```bash
docker compose --profile recon up -d
```

**Attack scanners** for the URL workflow: `dalfox`, `domdig`, `xssfuzz`, `sqlmap`, `ghauri`, `sqlidetector`, `commix`, `sstimap`, `tinja`, `lfimap`, `lfihunt`, `recollapse`, `ssrfmap`, `wcvs`, `cacheboom`, `smugglex`, `http2smugl`, `nomore403`, `forbidden`, `graphql-cop`, `clairvoyance`, `graphw00f`, `snallygaster`, `mantra`, `trufflehog`, `git-dumper`, `gittools`, `upload-bypass`, `jwt-tool`, and `pphack`.

```bash
docker compose --profile vectors up -d
```

**Everything:**

```bash
docker compose --profile full up -d
```

### 4. Also tune Docker Desktop RAM (Windows and macOS)

If you are on an 8 GB laptop, allocate at least 4 to 6 GB to Docker Desktop (8 GB+ if you have 16 GB host RAM) and stop unused containers after finishing a heavy vector scan.

## Check that it worked

1. Check running container count and memory footprint:

```bash
docker ps --filter name=ars0n-framework-v2- --format "table {{.Names}}\t{{.Status}}"
docker stats --no-stream
```

2. Run `node scripts/doctor.mjs`. You will see a notice showing how many containers are running out of the total, reminding you that stopped scanners start automatically via `docker-broker` on demand.

## If something goes wrong

- **A scan fails with `the container ... does not exist`:** The scanner was never created. Run `docker compose --profile full up --no-start`. If its image is missing too, run `docker compose --profile full pull` first (ready-made images) or run `build.ps1` or `build.sh` (build from source).
- **Browser-heavy tools (`domdig`, `session-keeper`, screenshots) crash with OOM:** Close other heavy scans running at the same time or increase Docker memory allocation.

## Related pages

- [What you need](../start/what-you-need.md)
- [Containers, ports and volumes](../reference/containers-ports-and-volumes.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)
- [Install and build](../fix/install-and-build.md)
