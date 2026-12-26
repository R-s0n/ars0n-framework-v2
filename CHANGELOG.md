# Changelog

All notable changes to **Ars0n Framework v2** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0-rc.1] - 2026-12-15

### Security
- **Unified Authentication & Multi-User RBAC (Phase 2A/2B):** Added Argon2id password authentication, WebAuthn passkeys, TOTP MFA with hashed recovery codes, invite-only user onboarding, `admin` / `member` instance roles, per-target visibility (`workspace` vs `restricted`) and collaborator ACLs (`owner`, `editor`, `viewer`) with audited admin override, and fail-closed RBAC middleware across all 775+ Go route bindings.
- **External Master KEK Secrets Vault:** Moved AES-256-GCM master key out of PostgreSQL into `ARS0N_MASTER_KEY` / `/run/secrets/ars0n_master_key` (required in `ARS0N_PUBLIC_MODE=true`), encrypting API keys, webhook secrets, Burp credentials, and session tokens with table/row AAD.
- **Docker Execution Broker & 4-Network Segmentation (Phase 2D):** Removed `/var/run/docker.sock` and raw `docker-cli` from `api`. Added isolated `docker-broker` on internal `control-net` enforcing strict container/image/flag allowlists, segmented the stack into `edge-net`, `control-net` (`internal: true`), `scanner-net`, and `keeper-egress-net`, added read-only wordlist mounts, `cap_drop: [ALL]`, `no-new-privileges:true`, and PID limits.
- **SSRF & Cloud IMDS Protection:** Added DNS-pinned `TargetEgressDialContext` blocking cloud metadata endpoints unconditionally and private/loopback targets in public mode, plus an in-container IP-pinning CONNECT egress proxy and private `session_keeper_ipc` volume for `session-keeper`.
- **Remote MCP Server Hardening (Phase 2C):** Added Streamable HTTP (`/mcp`) alongside legacy SSE (`/sse`), OAuth 2.1 metadata/DCR/PKCE S256, constant-time Bearer auth bound to `userId` and capability scopes (`mcp:read`, `mcp:hunt`, `mcp:secrets`), direct-SQL secret-table denylist, prompt-injection fencing, and `GOAL_GATE` enforcement.
- **Chrome Extension Hardening (Phase 2B/4B):** Added 1-click scoped pairing (`ars0n_ext_...`), HTTPS default enforcement for remote hosts, private `MessageChannel` page IPC, `!sender.tab` privilege checks, Shadow DOM recording indicator, gated keepalive ports, removed unused `activeTab`/`webNavigation` permissions, and moved `debugger` to `optional_permissions`.
- **Stop-Ship Fixes (Phase 0):** Eliminated command injection patterns in Go runners, hardened `.rs0n` bundle import against SQLi/table overwrite/gzip bombs/SSRF, closed MCP export path traversal, redacted secrets from logs and scan commands, and added `docker-compose.prod.yml` + `caddy/Caddyfile` TLS edge overlay.

### Added
- **Versioned PostgreSQL 18.6 Migration Engine (Phase 1A):** Transactional `server/migrations/` runner with advisory locks, consolidated baseline (`0001`), FK integrity cleanup (`0002`), 63 performance indexes + `pg_trgm` GIN indexes (`0003`), `BYTEA` screenshot storage (`0004`), and auth/RBAC schema (`0005`).
- **Operational Reliability (Phase 1B/1C):** Streaming O(1) RAM `.rs0n` bundle export with default secret redaction, graceful `SIGTERM`/`SIGINT` server shutdown, `/healthz`, `/readyz`, `/version`, remote container PID cancellation on scan cancel/timeout, and automatic stopped-scanner startup in `docker-broker`.
- **Distribution & Governance (Phase 4):** Added `docker-compose.ghcr.yml`, `docker-compose.profiles.yml`, `.github/workflows/release-images.yml` (multi-arch `linux/amd64` + `linux/arm64` GHCR with Cosign + SBOM + provenance), `.github/workflows/release.yml`, `scripts/doctor.mjs`, `scripts/bump-version.mjs`, `scripts/package-extension.mjs`, `scripts/supply-chain/release-audit.mjs`, single root `VERSION`, full `GPL-3.0` governance suite, and 6 user guides under `docs/`.

### Fixed
- **Quiet `.rs0n` imports:** Importing a file never starts traffic. Auto scans that were still running when the file was exported arrive as interrupted, and imported session keepers and self-refreshing tokens arrive switched off. Older files with two unfinished auto scans on one target no longer lose rows, and imports of `1.0` files report the rows that really loaded.
- **Saved API keys and two-factor sign-in after an update:** The generated encryption key now has its own Docker volume. Before, every update created a new key, and what was encrypted with the old one could not be read anymore.
- **Importing your own `.rs0n` export:** Exports leave saved tokens, cookies and passwords out. Importing such a file into the install it came from no longer replaces the saved ones with `[REDACTED]`. The export window can include them if you switch that on.
- **Passive OSINT:** A target nobody has catalogued yet is a completed scan with 0 subdomains, not a failed one. The scan fails only when no source answers. AlienVault OTX was removed because its API now needs an account.

### Changed
- **Tree-structured workflow rail and dotted numbering:** Replaced flat workflow numbers and URL rail groups with parent-child step trees (`1`, `1.1`, `1.1.1`) across Company, Wildcard, and URL workflows, moved Trim and Consolidate network ranges into step 1 of Company, kept Wildcard Round 1 Probe enabled with 0 subdomains, gated Round 2/3 httpx counts on scan freshness, moved endpoint-fed attack classes under Endpoints, added tree guide lines and long-branch folding in the rail, and added nested workflow handoff steps (`url-workflow`, `wildcard-workflow`).
- **Step dependency locks and data endpoint:** Added `GET /scopetarget/{id}/data` (sharing Company root-domain collection with Consolidate), fail-open step locks in the workflow rail and step panes, a locked-step panel with runnable provider links and per-visit `"Show the tools anyway"` override, and green live unlock notices when a prerequisite becomes available.
- **Scope target switcher, Knowledge base and Tools:** The switcher is a dropdown with a filter and a link to the Scope targets page. The Knowledge base and Tools are full pages, and every article has its own link.
- **Frontend Performance & Design System (Phase 3):** Set global `data-bs-theme="dark"` and `color-scheme: dark`, unified semantic `--af-*` tokens in `client/src/styles/tokens.css`, removed 21 unscoped `<style>` blocks, built shared UI primitives (`ErrorBoundary`, `ToastProvider`, `ConfirmModal`, `AppModal`, `StateBlocks`, `ToolCard`, `DataTable`), replaced all native `window.confirm()`/`window.alert()` popups, lazy-loaded all 115 modals and the attack catalog (cutting initial JS by 81% from 3.29 MB to 628 KB), converted LaunchPad PNGs to AVIF (-93%), unified icons onto `bootstrap-icons`, and wired error toasts onto scan launchers.

## [beta-0.1.2] - 2026-08-01
- Prior beta release before the v2.0 hardening, migration, UI, and distribution overhaul.
