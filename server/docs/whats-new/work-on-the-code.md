---
title: Work on the code
type: how-to
summary: Set up, test and add a scanner.
---

## Before you start

- Clone the repository and install Go, Node.js 24, Python 3, and Docker with Compose v2.
- The history of the repository was rewritten on 2026-12-27, so `git pull` fails in an older clone. Clone it again.
- Never run Go database tests against a live `DATABASE_URL`. Use an isolated test database via `TRIAGE_TEST_DATABASE_URL`.
- Never run `docker compose up -d --build` across the full stack; always use `./build.sh`, `.\build.ps1`, or single-service rebuilds (`docker compose build <service>`).

### Repository layout

| Path | Responsibility |
| --- | --- |
| `server/` | Go API (`gorilla/mux`, `pgx v5`), auth/RBAC, Master KEK vault, SQL migrations, embedded `server/docs/` and `server/knowledge-base/`. |
| `client/` | React 19 + Vite SPA, semantic `--af-*` tokens, Vitest suite. |
| `docker/docker-broker/` | Go Docker Execution Broker (sole `/var/run/docker.sock` holder + allowlist policy). |
| `docker/oracle/` | Deliberately vulnerable Go canary target for active vector scanners. |
| `docker/mcp-server/` | Node.js 24 MCP server (163 tools, Streamable HTTP `/mcp`, OAuth 2.1, legacy `/sse`, 20 agent roles). |
| `docker/session-keeper/` | Node.js + Puppeteer headless Chromium session keeper + SSRF-safe CONNECT proxy. |
| `docker/waf-probe/` | Python WAF and rate-limit behavioral probe. |
| `docker/_bases/` | 5 shared base images (`alpine`, `debian`, `chromium`, `node-chromium`, `python311`). |
| `docker/<tool>/` | 50 isolated security scanner Dockerfiles. |
| `extension/` | Manifest V3 Chrome extension for manual crawling and auth flow recording. |
| `scripts/` | Build, generator, packaging, and supply-chain audit scripts. |

## Steps

### 1. Run the test suites

```bash
# Go API
cd server && go vet ./... && go build ./... && TRIAGE_ALLOW_UNMEASURED=1 go test -race -count=1 ./...

# Go Docker Broker & Canary Oracle
cd docker/docker-broker && go vet ./... && go test -race -count=1 ./...
cd docker/oracle && go vet ./... && go test -race -count=1 ./...

# React Client (includes UI contract, token, and docs integrity checks)
cd client && npm ci --ignore-scripts && npx vitest run && npm run build

# MCP Server
cd docker/mcp-server && npm ci --ignore-scripts && npm test

# Session Keeper
cd docker/session-keeper && node --test keeperLib.test.mjs egressProxy.test.mjs

# Chrome Extension
cd extension && node popup.test.mjs && node injected.test.mjs && node scoperules.test.mjs \
  && node lib/scope.test.mjs && node lib/state.test.mjs && node lib/deepcapture.test.mjs \
  && node lib/captureStages.test.mjs && node lib/auth.test.mjs

# WAF Probe
cd docker/waf-probe && python3 -m unittest discover -s probe_tests -v
```

### 2. Keep generated files and `VERSION` in sync

Whenever you change tools, routes, settings, MCP tools, attack catalogs, or knowledge base files, regenerate and verify:

```bash
# Update exported docs data if tools/routes/settings/MCP changed:
cd server && UPDATE_DOCS=1 go test -run TestExportDocsData .
cd client && UPDATE_DOCS=1 npx vitest run src/data/docsExport.test.js
cd docker/mcp-server && UPDATE_DOCS=1 node --test test/docsExport.test.js

# Regenerate Markdown blocks and verify all checks:
node scripts/gen-docs.mjs
node scripts/gen-docs.mjs --check
node scripts/gen-attack-catalog.mjs --check
node scripts/gen-knowledge-index.mjs --check
node scripts/bump-version.mjs --check
node scripts/supply-chain/release-audit.mjs
```

### 3. Rebuild one service during local development

```bash
docker compose build api
docker compose up -d --no-deps api
```

### 4. Add or update a scanner container

1. Pin the external base image by full `@sha256:` digest (or inherit from one of the 5 shared images in `docker/_bases/`).
2. Pin all Go, Python, and Node tool versions explicitly (no `go install ...@latest`, no `curl | sh`).
3. Keep the `emSign ECC Root CA - G3` removal check present in the Dockerfile.
4. Attach the service strictly to `scanner-net` with `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, and a `pids_limit`.
5. Register the container in `docker/docker-broker/policy.go`, `docker-compose.ghcr.yml`, and `docker-compose.profiles.yml`.
6. Update `THIRD_PARTY_NOTICES.md`, add its tool doc/metadata, regenerate docs, and run `node scripts/supply-chain/release-audit.mjs`.

## Check that it worked

- All 8 test suites exit `0`.
- `node scripts/gen-docs.mjs --check`, `node scripts/bump-version.mjs --check`, and `node scripts/supply-chain/release-audit.mjs` all pass cleanly.
- All Compose overlays validate with `docker compose config --quiet`.

## If something goes wrong

- **`gen-docs.mjs --check` fails:** Check whether a new tool, route, setting, or link is missing or out of sync, or whether an em dash or en dash slipped into a page.
- **`release-audit.mjs` fails:** Check the exact Dockerfile, lockfile, or GitHub Actions SHA line reported in stdout.

## Related pages

- [How it is built](../run/how-it-is-built.md)
- [Check what you downloaded](../security/check-what-you-downloaded.md)
- [Contribute](./contribute.md)
- [Licenses](../security/licenses.md)
