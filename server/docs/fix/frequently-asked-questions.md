---
title: Frequently asked questions
type: troubleshooting
summary: Short answers.
---

## What you see

Quick answers to the questions people ask most often when installing, hosting, or sharing Ars0n Framework v2.

## Why it happens

Self-hosted security tools have several moving parts (Docker builds, API keys, permissions, and team roles). These short answers point straight to the right page.

## Fix

### Is Ars0n Framework v2 free and open source?

Yes. It is free, open-source software under **GPL-3.0** with no CLA. Optional third-party recon sources (such as SecurityTrails, Censys, and Shodan) require your own provider API keys. See [Licenses](../security/licenses.md).

### Can I run it on a cloud VPS instead of my laptop?

Yes. Deploy with `docker-compose.prod.yml` for automatic Let's Encrypt HTTPS through Caddy, external secrets, authenticated remote MCP, and scanner egress firewall rules. See [Run it on a server](../run/run-it-on-a-server.md).

### Why does building from source take longer than pulling GHCR images?

Building from source compiles 5 shared internal base images plus 57 service images one at a time for reliability (25 to 45 minutes on a cold cache). Pulling signed multi-arch images via `docker-compose.ghcr.yml` downloads shared Chromium, Python, Alpine, and Debian layers once and usually takes 2 to 5 minutes. See [Install](../start/install.md).

### Do I need API keys to use the framework?

No. Most Company, Wildcard, and URL tools work without API keys. Adding keys under **Settings > API keys** (encrypted at rest with AES-256-GCM) unlocks additional passive discovery sources. See [API keys](../reference/api-keys.md).

### Can I share one instance with teammates?

Yes. Admins can generate single-use invite links, assign instance roles (**`admin`** or **`member`**), and set each target's visibility to **`workspace`** or **`restricted`** with per-target collaborator roles (**`owner`**, **`editor`**, or **`viewer`**). See [Add people and set roles](../run/add-people-and-set-roles.md) and [Share a target](../run/share-a-target.md).

### Is there a community forum or Discord server?

The community lives on the free forum at [rs0n.win](https://rs0n.win) and on [GitHub Discussions](https://github.com/R-s0n/ars0n-framework-v2/discussions). There is no Discord server.

### Can I submit a pull request?

During Year 1 (Stage 0) of the v2.0 cycle, direct external pull requests are paused while the solo maintainer stabilizes v2.0. You can file bug reports, request upstream tool updates, join GitHub Discussions, and maintain your own GPL-3.0 forks. See [Contribute](../whats-new/contribute.md).

### Is it legal to use this tool?

Only test assets you own or have explicit written permission to test (such as an active bug bounty program scope). See [Test only what you may](../start/test-only-what-you-may.md).

## Still stuck

- Search all 225 documentation pages and error fixes with `Ctrl K` (or `Cmd K` on macOS).
- Ask a question in [GitHub Discussions](https://github.com/R-s0n/ars0n-framework-v2/discussions) or on [rs0n.win](https://rs0n.win). See [Get help](./get-help.md).
