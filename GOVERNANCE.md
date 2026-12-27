# Governance Model

This document explains how **Ars0n Framework v2** is governed, how decisions are made, and the transparent path from Year 1 solo stewardship to broader community participation.

## Core Principles

1. **Pure Open Source (`GPL-3.0`):** Ars0n Framework v2 stays licensed under `GPL-3.0`. There is no AGPL re-licensing and no Contributor License Agreement (CLA). Anyone is free to fork, study, modify, and self-host the framework.
2. **Sustainable Maintenance Over Burnout:** Security frameworks require strict supply-chain auditing, digest pinning, and careful review of every container and privileged boundary. We prioritize clear boundaries and predictable maintenance over unreviewed merge velocity.
3. **Clear Separation From Commercial Hosting:** Ars0n Framework v2 is a standalone, free, self-hosted open-source application. Any hosted services offered separately by **Ars0n Security** (such as `rs0n.io` or future `rs0n.ai` hosting) do not lock down or paywall the open-source framework.

## Maintainer Structure

- **Project Founder & Benevolent Maintainer:** Harrison Richardson (`rs0n`), founder of Ars0n Security.
- **Decision Authority:** Architectural direction, security boundaries, release cutting, and supply-chain verification are owned by the project maintainer during Stage 0.

## Phased Community Graduation Roadmap

| Stage | Target Window | Scope of Community Participation | Governance Mechanics |
|---|---|---|---|
| **Stage 0 (Current)** | Year 1 (v2.0.x launch cycle) | GitHub Issues (bugs and tool updates), GitHub Discussions (Q&A, ideas, show & tell), private security reports, community forks | Solo-maintainer commits; `.github/workflows/pr-policy.yml` politely closes external PRs to keep review queues honest |
| **Stage 1** | Year 2 Q3 | Invite 2 to 4 proven community hunters (vetted via Discussions and `rs0n.win`) to GitHub Triage roles; open PRs for `docs/`, `knowledge-base/`, and `wordlists/` | Transfer repo to dedicated `ars0n-security` GitHub org; pure `GPL-3.0` + DCO `Signed-off-by` |
| **Stage 2** | Year 2 Q4 | Open PRs for `docker/<tool>/` updates gated by `scripts/supply-chain/sccheck.mjs` and automated per-tool CI builds | DCO + required supply-chain gate + maintainer approval |
| **Stage 3** | Year 3+ | Issue-first core PRs (`server/`, `client/`, `docker/mcp-server/`, `extension/`) with 1 to 2 trusted co-maintainers | Full integration CI + code owners + maintainer consensus |

## Supply-Chain Standards

Every container base image, lockfile, and third-party binary in this repository is governed by [scripts/supply-chain/README.md](./scripts/supply-chain/README.md):
- Every `FROM` image is pinned by multi-arch `@sha256:` digest.
- No unverified `curl | sh` installers or unpinned `:latest` / `@latest` fetches.
- Lockfile and CA bundle integrity gates run automatically on every CI build.
