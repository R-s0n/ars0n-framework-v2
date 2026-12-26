# Development & Testing Guide

This guide covers running local test suites, regenerating code artifacts, bumping versions, packaging the Chrome extension, and running the supply-chain release audit before committing changes.

> **Contribution policy note:** During Year 1 (Stage 0) of the v2.0 release cycle, direct external pull requests are paused while the maintainer stabilizes the v2.0 architecture. See [CONTRIBUTING.md](../CONTRIBUTING.md) and [GOVERNANCE.md](../GOVERNANCE.md) for details. Forks under GPL-3.0 are always welcome.

## Repository Layout

| Path | Stack / Responsibility |
| --- | --- |
| `server/` | Go API (`gorilla/mux`, `pgx v5`), authentication/RBAC, AES-256-GCM vault, migrations, scan orchestration. |
| `client/` | React 19 + Vite SPA, Bootstrap 5 + Bootstrap Icons, Vitest test suite. |
| `docker/docker-broker/` | Go Docker Execution Broker (sole `/var/run/docker.sock` holder + allowlist policy + auto-start). |
| `docker/oracle/` | Deliberately vulnerable Go canary target used to verify scanner fidelity. |
| `docker/mcp-server/` | Node.js 24 MCP server (161 tools, Streamable HTTP `/mcp`, OAuth 2.1, legacy `/sse`, 20 agent roles). |
| `docker/session-keeper/` | Node.js + Puppeteer durable headless Chromium session keeper + SSRF-safe CONNECT proxy. |
| `docker/waf-probe/` | Python WAF & rate-limit behavioral probe. |
| `docker/_bases/` | 5 shared internal base images (`alpine`, `debian`, `chromium`, `node-chromium`, `python311`) deduplicating Chromium, Python, Alpine, and Debian layers across tools. |
| `docker/<tool>/` | 50 isolated open-source security scanner Dockerfiles (including native multi-arch `gau`). |
| `extension/` | Manifest V3 Chrome extension for manual crawling and auth flow recording. |
| `scripts/` | Build/release/audit helpers (`doctor.mjs`, `bump-version.mjs`, `package-extension.mjs`, `gen-*.mjs`, `supply-chain/`). |
| `caddy/` & `nginx/` | Production TLS edge config (`caddy/Caddyfile`) and local dev proxy (`nginx/nginx.conf`). |

## Running All Test Suites

Every subsystem runs cleanly locally and is enforced in `.github/workflows/ci.yml`:

### 1. Go API (`server/`)

```bash
cd server
go vet ./...
go build ./...
TRIAGE_ALLOW_UNMEASURED=1 go test -race -count=1 ./...
```

### 2. Go Docker Broker (`docker/docker-broker/`)

```bash
cd docker/docker-broker
go vet ./...
go build ./...
go test -race -count=1 ./...
```

### 3. Go Canary Oracle (`docker/oracle/`)

```bash
cd docker/oracle
go vet ./...
go build ./...
go test -race -count=1 ./...
```

### 4. React Client (`client/`)

```bash
cd client
npm ci --ignore-scripts
npx vitest run
npm run build
```

The UI contract test (`npx vitest run src/styles/uiContract.test.js`) enforces tool record names, one-lines, closed status words, and requirement vocabularies with zero allowlist.

### 5. MCP Server (`docker/mcp-server/`)

```bash
cd docker/mcp-server
npm ci --ignore-scripts
npm test
```

### 6. Session Keeper (`docker/session-keeper/`)

```bash
cd docker/session-keeper
node --test keeperLib.test.mjs egressProxy.test.mjs
```

### 7. Chrome Extension (`extension/`)

```bash
cd extension
node popup.test.mjs
node injected.test.mjs
node scoperules.test.mjs
node lib/scope.test.mjs
node lib/state.test.mjs
node lib/deepcapture.test.mjs
node lib/captureStages.test.mjs
node lib/auth.test.mjs
```

### 8. WAF Probe (`docker/waf-probe/`)

```bash
cd docker/waf-probe
python3 -m unittest discover -s probe_tests -v
```

## Generators, Versioning, and Packaging

### Keep Generated Files in Sync

If you edit attack vector definitions or vendored knowledge base files, regenerate and verify:

```bash
node scripts/gen-attack-catalog.mjs
node scripts/gen-knowledge-index.mjs

# Verify no drift (also run in CI)
node scripts/gen-attack-catalog.mjs --check
node scripts/gen-knowledge-index.mjs --check
```

### Single Source of Truth for `VERSION`

Root `VERSION` syncs across `client/package.json`, `client/package-lock.json`, `docker/mcp-server/package.json`, `docker/mcp-server/package-lock.json`, `extension/manifest.json`, and `server/main.go`:

```bash
# Check all manifests match VERSION
node scripts/bump-version.mjs --check

# Bump all manifests atomically
node scripts/bump-version.mjs --set 2.0.0
```

### Package the Chrome Extension

```bash
node scripts/package-extension.mjs
```

Produces a deterministic archive under `dist/ars0n-manual-crawl-extension-<version>.zip` excluding tests and documentation.

### Run the Pre-Release Supply-Chain & Invariant Audit

```bash
node scripts/supply-chain/release-audit.mjs
```

Verifies:
- SHA-256 integrity of `scripts/supply-chain/sccheck.mjs` and `pyhash.mjs`
- All 62 Dockerfiles (including the 5 shared internal bases under `docker/_bases/`) pin external base images by `@sha256:` digest, forbid `curl | sh`, forbid `go install ...@latest`, and verify removal of `emSign ECC Root CA - G3`
- PostgreSQL 18.6 (`postgres:18.6-trixie`) digest pin is intact
- Only `docker-broker` mounts `/var/run/docker.sock`
- `VERSION` sync, attack catalog, and knowledge index are up to date
- All 10 GPL-3.0 OSS governance documents exist
- Every GitHub Actions `uses:` line in `.github/workflows/*.yml` is pinned to a 40-character commit SHA

## Building & Rebuilding Containers Safely

**Never run `docker compose up -d --build` across the full stack.** Docker 29's containerd image store has parallel-export snapshot races when building dozens of containers concurrently.

- **Full stack build:** Always use `./build.sh` (Linux/macOS) or `.\build.ps1` (Windows).
- **Single-service rebuild during development:** Build one service at a time, then recreate only that container:
  ```bash
  docker compose build api
  docker compose up -d --no-deps api
  ```
- **Validate all Compose overlays after editing `docker-compose*.yml`:**
  ```bash
  docker compose config --quiet
  docker compose -f docker-compose.yml -f docker-compose.ghcr.yml config --quiet
  docker compose -f docker-compose.yml -f docker-compose.profiles.yml --profile full config --quiet
  ARS0N_DOMAIN=example.com \
  ARS0N_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
  ARS0N_BROKER_TOKEN=dev-validation-token-123456 \
  DB_PASSWORD=dev-validation-password \
  docker compose -f docker-compose.yml -f docker-compose.prod.yml config --quiet
  ```
- **Run live health diagnostics:**
  ```bash
  node scripts/doctor.mjs
  ```

## Adding or Updating a Scanner Container

1. Pin the base image by full `@sha256:` digest (never `:latest`).
2. Pin all Go/Python/Node tool versions explicitly (no `go install ...@latest`, no piped `curl | sh`).
3. Include the `emSign ECC Root CA - G3` removal assertion (see any existing `docker/*/Dockerfile`).
4. Attach the service strictly to `scanner-net` with `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, and a sensible `pids_limit`.
5. Register the container name/image in `docker/docker-broker/policy.go`, `docker-compose.ghcr.yml`, and `docker-compose.profiles.yml`.
6. Document the upstream tool license in `THIRD_PARTY_NOTICES.md` and run `node scripts/supply-chain/release-audit.mjs`.
