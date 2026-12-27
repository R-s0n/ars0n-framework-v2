---
title: How scanners are kept apart
type: concept
summary: Networks, the Docker broker and its limits.
---

## What it is

Every open-source scanner in Ars0n Framework v2 runs inside its own unprivileged Docker container on an isolated network (`scanner-net`), launched through a policy-enforcing **Docker Execution Broker** (`docker-broker`). Neither the Go API nor any scanner ever touches `/var/run/docker.sock` directly.

## Why it matters

Recon and active attack tools parse untrusted HTML, JavaScript, DNS packets, HTTP/2 frames, and Git objects from external targets. If a bug in an upstream scanner leads to code execution inside that tool's container, isolation guarantees it cannot reach PostgreSQL, your Master KEK, your browser session store, or the host Docker daemon.

## How it works in the app

### 1. Isolated Docker Execution Broker (`docker-broker`)

- `docker-broker` is the **only** container in `docker-compose.yml` that mounts `/var/run/docker.sock` (verified automatically by `scripts/supply-chain/release-audit.mjs` and CI).
- It lives strictly on `control-net` (`internal: true`) at `http://docker-broker:23750` and requires a token on every call. On its first start it makes a random token for this install and keeps it in the `broker_token` volume, which only `docker-broker` and `api` mount. If you set `ARS0N_BROKER_TOKEN` in `.env`, that one is used. A server install must set it.
- Everything that `api` itself connects to for a target goes through one check: scans, the IP and port scan, replays and the Request Repeater. It refuses `docker-broker`, `db`, `api` and the other services of the framework, by name and by address. Your own private lab targets still work.
- Inside `api`, a lightweight `docker` shim binary translates internal `exec`, `run`, `cp`, `ps`, and `inspect` requests into authenticated HTTP calls to `docker-broker`.
- `docker/docker-broker/policy.go` enforces an explicit allowlist:
  - Only allowlisted Ars0n scanner container names and allowlisted images may be run or exec'd.
  - Dangerous flags (`--privileged`, `--cap-add`, `--pid=host`, `--net=host`, `--userns`, `--device`, arbitrary host bind mounts, and non-scanner networks) are rejected.
  - Stopped scanner containers are started on demand via the Docker Engine API before running `exec`.

### 2. Four-Network Segmentation

- `scanner-net` connects only the 50 scanner containers and the deliberately vulnerable canary `oracle` (`http://oracle:8000`). No scanner can connect to `db`, `api`, `docker-broker` or `session-keeper`, by name or by address.
- `control-net` (`internal: true`) has no default internet gateway and isolates `api`, `db`, `docker-broker`, `mcp-server`, and `oracle`.
- `keeper-egress-net` isolates `session-keeper` (headless Chromium). It talks to `api` only through JSON state files in the shared `session_keeper_ipc` volume and sends all browser traffic through an IP-pinning CONNECT proxy (`egressProxy.mjs`) that enforces target scope and blocks private/IMDS IPs.

A scanner can still open the ports that the app publishes on your computer, like every other program there. On a local install that is the web app, and with Docker Desktop also the MCP server on port `3001`. Both ask for a sign-in or a token first. On a server only Caddy has open ports, and the [firewall script](../run/network-and-firewall.md) also closes the private addresses for scanners.

### 3. Container Runtime Hardening

Every scanner container runs with:

- `cap_drop: [ALL]` (no Linux capabilities)
- `security_opt: [no-new-privileges:true]`
- Explicit `pids_limit` (prevents fork bombs)
- Read-only `./wordlists` mounts where wordlists are needed
- Remote container process cancellation when you stop or time out a scan

## Related pages

- [How it is built](../run/how-it-is-built.md)
- [Network and firewall](../run/network-and-firewall.md)
- [Harden a server](./harden-a-server.md)
- [Check what you downloaded](./check-what-you-downloaded.md)
