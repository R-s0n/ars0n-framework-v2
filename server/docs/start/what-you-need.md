---
title: What you need
type: reference
summary: Computer, memory, disk space, Docker and browser.
---

## The list

Check these requirements before installing Ars0n Framework v2. You can verify them automatically after cloning the repository with `node scripts/doctor.mjs`.

| Requirement | Minimum (lightweight profile) | Recommended (full stack) | Notes |
| --- | --- | --- | --- |
| Operating system | Windows 10/11 (WSL 2), macOS 13+, or Linux | Windows 11, macOS Apple Silicon/Intel, or Ubuntu 24.04 | Multi-arch `linux/amd64` and `linux/arm64` supported. |
| CPU | 2 cores | 4+ cores | More cores speed up local source builds and parallel scans. |
| Memory (RAM) | 8 GB host RAM | 16 GB+ host RAM | Use `docker-compose.profiles.yml` on 8 GB machines so idle scanners stay stopped. |
| Free disk space | 15 GB free | 25 GB to 60 GB free | Full stack builds or pulls 59 Compose services plus shared bases and scan data. |
| Docker | Docker Desktop or Docker Engine + Compose v2 | Latest Docker Engine + Compose v2 (`docker compose`) | Legacy `docker-compose` v1 is not supported. |
| Git | Git 2.30+ | Latest Git | Needed to clone the repository and run `update.sh` / `update.ps1`. |
| Node.js (optional) | Node 20+ | Node 24 | Only needed on your host to run `node scripts/doctor.mjs` or developer tests. |
| Browser | Modern Chromium, Firefox, or Safari | Google Chrome or Chromium | Chrome / Chromium is required if you plan to use the Manual Crawling Extension. |
| Open host ports (local) | TCP `80` and `127.0.0.1:3001` | TCP `80` and `127.0.0.1:3001` | Port `80` serves the web UI; `127.0.0.1:3001` serves the local MCP server. |
| Open host ports (VPS) | TCP `80`, TCP `443`, UDP `443` | TCP `80`, TCP `443`, UDP `443` | Used by Caddy for automatic Let's Encrypt HTTPS. Keep DB, API, Broker, and MCP closed. |

## Notes

- **Prebuilt images vs. building from source:** Pulling prebuilt GHCR images with `docker-compose.ghcr.yml` takes 2 to 5 minutes because shared Chromium, Python, Alpine, and Debian base layers are downloaded once. Building from source compiles 5 shared internal base images plus 57 service images locally one at a time, taking 25 to 45 minutes on a cold cache.
- **PostgreSQL 18.6:** The stack pins PostgreSQL 18.6 (`postgres:18.6-trixie`). Never change the major version in `docker-compose.yml` manually.
- **Memory allocation in Docker Desktop:** On Windows and macOS, check Docker Desktop **Settings > Resources** and make sure Docker itself is allowed to use at least 8 GB of RAM (12 GB+ for full-stack workloads).
- **On-demand scanner start:** If you start with a smaller profile (`core` or `recon`), `docker-broker` starts a stopped scanner when you use it. The scanner containers must exist for that. [Use less memory](../run/use-less-memory.md) shows how to create them.

## Related pages

- [Install](./install.md)
- [Use less memory](../run/use-less-memory.md)
- [Run the doctor](../fix/run-the-doctor.md)
- [Containers, ports and volumes](../reference/containers-ports-and-volumes.md)
