---
title: Run the doctor
type: troubleshooting
summary: One command checks your computer and your install.
---

## What you see

Something fails during install, startup, or normal scanning and you want to find out quickly whether the issue is Docker, disk space, memory, ports, PostgreSQL, or container state.

## Why it happens

Most installation and startup problems come from host configuration (Docker Desktop not running, Compose v1 instead of v2, port `80` in use, low free disk space, low RAM, or a missing egress firewall rule in public mode) rather than a bug inside the framework.

## Fix

Run the built-in pre-flight environment doctor from the root of your `ars0n-framework-v2` checkout:

```bash
node scripts/doctor.mjs
```

### What `doctor.mjs` checks

| Check | `[PASS]` | `[WARN]` | `[FAIL]` |
| --- | --- | --- | --- |
| **Host Memory** | `16 GB+` RAM | `8 GB` to `15.9 GB` (suggests `docker-compose.profiles.yml`) | Under `8 GB` RAM |
| **Free Disk Space** | `25 GB+` free | `15 GB` to `24.9 GB` free | Under `15 GB` free |
| **Docker CLI** | `docker` found on `PATH` | - | `docker` missing |
| **Docker Compose v2** | `docker compose version` succeeds | - | Compose v2 plugin missing |
| **Docker Daemon** | Engine reachable | - | Docker Desktop or `dockerd` stopped |
| **PostgreSQL Pin** | `docker-compose.yml` pins `postgres:18.x` | - | Missing PostgreSQL 18 pin |
| **Port 80 (Web UI)** | Free or serving Ars0n | - | - |
| **Port 3001 (MCP)** | Free or serving local MCP | - | - |
| **DB Role Init** | `ars0n-framework-v2-db-init-1` exited `0` or running | - | Exited non-zero |
| **Stack Status** | All created containers running (or none created yet) | Some scanner containers stopped (auto-start via `docker-broker` on demand) | - |
| **Scanner Egress Firewall** (Linux `ARS0N_PUBLIC_MODE=true`) | `ARS0N-EGRESS` blocks `169.254.0.0/16` | Missing `ARS0N-EGRESS` rule; run `setup-egress-firewall.sh` | - |

Fix any `[FAIL]` lines first, then re-run `node scripts/doctor.mjs` until it prints `0 failure(s)`.

## Still stuck

- Copy the `[PASS]`/`[WARN]`/`[FAIL]` output (it contains no secrets) and check [Find your error message](./find-your-error-message.md) or [Install and build](./install-and-build.md).
- If the issue persists, post the doctor output in [GitHub Discussions](https://github.com/R-s0n/ars0n-framework-v2/discussions) or [rs0n.win](https://rs0n.win). See [Get help](./get-help.md).
