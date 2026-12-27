# Ars0n Framework v2 Roadmap

This roadmap covers the **open-source (`GPL-3.0`) self-hosted Ars0n Framework v2**. Commercial hosted services offered separately by Ars0n Security are tracked independently.

## Completed (v2.0.0-rc.1)
- **Phase 0:** Critical security fixes (command injection, bundle SSRF/gzip/table allowlist, MCP export path confinement, secret redaction), boot data-loss fixes, and full GitHub Actions CI unlock across Go, React, MCP, Session Keeper, WAF Probe, and Chrome Extension suites.
- **Phase 1:** Versioned PostgreSQL 18.6 SQL migration engine, 63 performance indexes, streaming `.rs0n` bundles with secret redaction, remote container process cancellation, graceful shutdown, and Company/Wildcard/URL reliability fixes.
- **Phase 2:** Unified single/multi-user authentication (Argon2id, Passkeys, TOTP MFA, invites), per-target RBAC, external Master KEK vault, isolated Docker Execution Broker (removing `/var/run/docker.sock` from `api`), 4-network segmentation, SSRF/IMDS egress guards, hardened remote MCP (Streamable HTTP + OAuth 2.1 + scopes), and production Caddy TLS overlay.
- **Phase 3:** Dark-mode design tokens (`tokens.css`), elimination of 21 CSS leaks, shared UI primitives (`ErrorBoundary`, accessible toasts/confirms), 81% initial JS bundle reduction via lazy modals, AVIF asset optimization, and Bootstrap Icons unification.
- **Phase 4:** Automatic scanner container start in `docker-broker`, opt-in Compose profiles, multi-arch GHCR release pipeline with Cosign + SBOM, Chrome Web Store extension packaging, single-source `VERSION` sync, `GPL-3.0` governance, and comprehensive `docs/`.

## Next (Pre-GA Stabilization -> v2.0.0 GA)
- Controlled hunter early-access testing across Windows 11, macOS Apple Silicon, and Ubuntu 24.04 (both GHCR pull installs and local source builds).
- Full end-to-end pentest and regression pass on internet-exposed VPS deployments (`docker-compose.prod.yml`) and 10k+ asset `.rs0n` datasets.
- Chrome Web Store publication of the Manual Crawling Extension.
- Public `v2.0.0` GA release with signed multi-arch GHCR images.

## Post-v2.0 (v2.1+)
- Shared internal Docker base images (`python311`, `chromium`, `alpine`, `debian`) to further reduce local build time and image footprint.
- Native multi-arch `gau` and `amass` container wrappers eliminating remaining ephemeral Docker Hub pulls.
- Scheduled recurring scans and diff-based alerting for new subdomains, live services, and findings.
- Year 2 Stage 1 community transition (`ars0n-security` org, triage team, and DCO-based `docs/`/`knowledge-base/`/`wordlists/` pull requests).
