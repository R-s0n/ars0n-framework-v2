---
title: Release notes
type: reference
summary: Every version, newest first.
---

## The list

Release history for **Ars0n Framework v2** (follows Keep a Changelog and Semantic Versioning).

### `2.0.0-rc.1` (2026-12-15, plus pre-GA updates on `golive-v2`)

> [!WARNING]
> **Coming from Beta 0.1?** Do not run the `update.sh` or `update.ps1` of the beta, because it cannot install v2. Follow [Upgrade from the beta](../run/upgrade-from-the-beta.md). It keeps your data.

#### Security
- **Unified authentication and multi-user RBAC:** Argon2id passwords, WebAuthn passkeys, TOTP MFA with hashed recovery codes, single-use invites, `admin` and `member` instance roles, `workspace` and `restricted` target visibility with per-target `owner`/`editor`/`viewer` roles, and fail-closed RBAC middleware across all 801 Go route bindings.
- **External Master KEK vault:** AES-256-GCM encryption for API keys, webhook secrets, the Burp API key, TOTP secrets and session keeper passwords using `ARS0N_MASTER_KEY` or `/run/secrets/ars0n_master_key` (persisted locally in the `api_secrets` volume).
- **Docker Execution Broker and 4-network segmentation:** Removed `/var/run/docker.sock` from `api`, added allowlist-enforcing `docker-broker` on internal `control-net`, split services across `edge-net`, `control-net`, `scanner-net`, and `keeper-egress-net`, and applied `cap_drop: [ALL]`, `no-new-privileges:true`, and `pids_limit`.
- **SSRF and cloud IMDS protection:** DNS-pinned `TargetEgressDialContext` for everything `api` connects to for a target, which also refuses the services of the framework itself, IP-pinning CONNECT egress proxy in `session-keeper`, and `scripts/setup-egress-firewall.sh` for Linux VPS `DOCKER-USER` rules.
- **Hardened MCP server:** Streamable HTTP (`/mcp`) plus legacy SSE (`/sse`), OAuth 2.1 metadata/DCR/PKCE S256, scoped Bearer tokens (`mcp:read`, `mcp:hunt`, `mcp:secrets`), read-only `ars0n_mcp_ro` database role, prompt-injection fencing, and `GOAL_GATE`.
- **Chrome extension hardening:** 1-click scoped pairing (`ars0n_ext_...`), HTTPS enforcement on remote hosts, opt-in `debugger` Deep Capture, Shadow DOM badge, and zero idle keepalive ports.

#### Added
- **In-app Docs tab, Help panel, and failed-scan fixes:** 225 offline documentation pages plus 130 methodology lessons embedded in `api`, `Ctrl K` / `Cmd K` instant and full-text search, a persistent 432 px right Help panel with **This step**, **Tools**, and **Problems** tabs, `"How to fix it"` on failed scans, code-driven reference generators with CI freshness checks, and MCP `search_docs` and `read_docs` tools (bringing total MCP tools to 163).
- **Nested workflows and custom workflows:** Parent-child step trees with dotted numbering (`1`, `1.1`, `1.1.1`), fail-open step locks with green live unlock notices, nested Wildcard and URL handoff steps (`parent_id`), rail path breadcrumbs, `?t=<id>` Back-button navigation, target switching during Auto scan, and a full **Workflows** catalog and step editor with JSON import/export and Auto scan filtering.
- **Versioned PostgreSQL 18.6 migrations and reliability:** Transactional migrations (`0001` through `0009`), 63 performance indexes, streaming `.rs0n` exports with default secret redaction, quiet `.rs0n` imports with 2-pass parent-link resolution, remote container process cancellation, and on-demand scanner startup in `docker-broker`.
- **Distribution and supply-chain verification:** `docker-compose.ghcr.yml`, `docker-compose.profiles.yml`, `docker-compose.prod.yml` with Caddy TLS, multi-arch GHCR builds signed with Cosign + SBOM + provenance, `scripts/doctor.mjs`, `scripts/bump-version.mjs`, `scripts/package-extension.mjs`, and `scripts/supply-chain/release-audit.mjs`.

#### Fixed
- **Quiet `.rs0n` imports and safe self-reimport:** Importing a `.rs0n` file never starts background traffic and never overwrites existing saved tokens with `[REDACTED]`.
- **Encryption key persistence across updates:** Local generated keys live in the dedicated `api_secrets` Docker volume.
- **Full attack surface consolidation:** Fixed wildcard Amass joins (`*.` stripping and PostgreSQL `\y` CIDR boundary matching), preserved manual assets (`source = 'manual'`), and refreshed Nuclei configuration automatically.
- **Passive OSINT:** Zero-finding targets finish cleanly instead of failing; removed AlienVault OTX after it moved behind an account wall.

### `beta-0.1.2` (2026-08-01)

- Prior beta release before the v2.0 security hardening, migration engine, UI design system, nested workflows, and documentation overhaul.

## Notes

The canonical changelog file in the repository is `CHANGELOG.md`.

## Related pages

- [Known issues](./known-issues.md)
- [Roadmap](./roadmap.md)
- [Update the framework](../run/update-the-framework.md)
- [Upgrade from the beta](../run/upgrade-from-the-beta.md)
