<h1 align="center">
Ars0n Framework v2
</h1>

<p align="center">
  <a href="#about">About</a> &bull;
  <a href="#install">Install</a> &bull;
  <a href="#first-sign-in">First Sign-In</a> &bull;
  <a href="#documentation">Documentation</a> &bull;
  <a href="#ars0n-security-ecosystem">Ecosystem</a> &bull;
  <a href="https://www.youtube.com/@rs0n_live" target="_blank">YouTube</a> &bull;
  <a href="https://www.linkedin.com/company/ars0n-security/" target="_blank">LinkedIn</a> &bull;
  <a href="https://rs0n.win" target="_blank">Community</a>
</p>

<p align="center">
  <em>New v2 beta in final testing (GPL-3.0 Open Source)</em>
</p>

<div align="center"><img src="server/docs/images/tour-workspace.png" alt="Ars0n Framework v2 workspace showing nested workflows, step tree, and tool cards" width="840"></div>

## About

**Ars0n Framework v2** is a free, self-hosted, GPL-3.0 bug bounty reconnaissance and web application testing workbench built by Harrison Richardson (`rs0n`) and [Ars0n Security](https://ars0nsecurity.com).

It combines three strengths in one workspace without trying to replace manual hunting with AI:

- **Structured workflows:** End-to-end **Company**, **Wildcard**, and **URL** workflows with parent-child step trees, nested workflows, custom workflow editing, and ROI target ranking.
- **50+ isolated open-source scanners:** Every tool runs inside its own unprivileged container on `scanner-net` via `docker-broker`, backed by PostgreSQL 18.6, a Manifest V3 Chrome extension, a durable headless Chromium `session-keeper`, and an internal canary `oracle`.
- **AI assistant integration (MCP):** Built-in 163-tool Model Context Protocol (MCP) server (Streamable HTTP `/mcp`, OAuth 2.1, scoped Bearer tokens, 20 methodology-anchored agent roles, `GOAL_GATE`, and offline docs/knowledge tools).
- **Offline in-app docs and help:** more than 220 documentation pages, 130 methodology lessons, a persistent right Help panel next to every step, and one-click failed-scan fixes built right into the app.

> Only test assets you own or have explicit written authorization to test. See [Test only what you may](server/docs/start/test-only-what-you-may.md).

## Install

> The `main` branch is the new v2 beta while it goes through final testing. For the last tagged release, clone [`beta-0.1.2`](https://github.com/R-s0n/ars0n-framework-v2/releases/tag/beta-0.1.2) instead: `git clone --branch beta-0.1.2 https://github.com/R-s0n/ars0n-framework-v2.git`

Requires Docker Engine with **Docker Compose v2** (`docker compose`) and Git. See [What you need](server/docs/start/what-you-need.md) for memory and disk guidelines.

### Option A: Build from Source

Always use the sequential build script (never raw `docker compose up -d --build`):

**Windows (PowerShell):**
```powershell
git clone https://github.com/R-s0n/ars0n-framework-v2.git
cd ars0n-framework-v2
powershell -ExecutionPolicy Bypass -File build.ps1
```

**macOS / Linux:**
```bash
git clone https://github.com/R-s0n/ars0n-framework-v2.git
cd ars0n-framework-v2
./build.sh
```

### Option B: Prebuilt GHCR Images (2 to 5 Minutes)

Published with every v2 release tag. Until the first v2 release is tagged, use Option A.

```bash
git clone https://github.com/R-s0n/ars0n-framework-v2.git
cd ars0n-framework-v2
echo "COMPOSE_PATH_SEPARATOR=," >> .env
echo "COMPOSE_FILE=docker-compose.yml,docker-compose.ghcr.yml" >> .env
docker compose pull
docker compose up -d
```

On Windows PowerShell, write the two lines with `Add-Content .env "..."` instead of `echo`. See [Install](server/docs/start/install.md).

- **Want to stay on one version?** These images come from the tag `latest`, which is always the newest version, betas included. Run `git checkout <version>` and put `ARS0N_IMAGE_TAG=<version>` in `.env`, for example `v2.0.0-beta.1`.
- **Port 80 is in use?** Put `ARS0N_HTTP_PORT=8080` in `.env`, run `docker compose up -d` and open `http://localhost:8080`.
- **8 GB of RAM or less?** Let scanners start only when you need them. See [Use less memory](server/docs/run/use-less-memory.md).

### Coming from Beta 0.1?

Do not run the `update.sh` or `update.ps1` of the beta, because it cannot install v2. Follow [Upgrade from the beta](server/docs/run/upgrade-from-the-beta.md). It keeps your data.

## First Sign-In

1. Grab the one-time setup bootstrap token from the `api` logs:
   ```bash
   docker logs ars0n-framework-v2-api-1 2>&1 | grep -i bootstrap
   ```
   (On Windows PowerShell: `docker logs ars0n-framework-v2-api-1 2>&1 | Select-String -Pattern "bootstrap"`)
2. Open `http://localhost/setup`, paste the bootstrap token, and create your initial `admin` account.
3. Verify your install at any time with:
   ```bash
   node scripts/doctor.mjs
   ```

## Documentation

Full documentation (more than 220 pages plus 130 methodology lessons) ships offline inside the **Docs** tab of the app and lives under `server/docs/`:

| Topic | Start here |
| --- | --- |
| **Start here** | [What Ars0n Framework does](server/docs/start/what-ars0n-framework-does.md), [Install](server/docs/start/install.md), [Create your account](server/docs/start/create-your-account.md), [Your first target](server/docs/start/your-first-target.md) |
| **Workflows** | [How workflows work](server/docs/workflows/how-workflows-work.md), [A workflow inside a workflow](server/docs/workflows/a-workflow-inside-a-workflow.md), [Build your own workflow](server/docs/workflows/build-your-own-workflow.md) |
| **Authenticated scanning** | [Install and pair the browser extension](server/docs/guides/install-and-pair-the-browser-extension.md), [Record a manual crawl](server/docs/guides/record-a-manual-crawl.md), [Record a login](server/docs/guides/record-a-login.md), [Keep a session alive](server/docs/guides/keep-a-session-alive.md) |
| **AI assistants (MCP)** | [What an assistant can do](server/docs/assistants/what-an-assistant-can-do.md), [Connect Claude Code](server/docs/assistants/connect-claude-code.md), [Choose what it may do](server/docs/assistants/choose-what-it-may-do.md), [Assistant tool reference](server/docs/assistants/assistant-tool-reference.md) |
| **Self-hosting and operations** | [How it is built](server/docs/run/how-it-is-built.md), [Run it on a server](server/docs/run/run-it-on-a-server.md), [Update the framework](server/docs/run/update-the-framework.md), [Back up](server/docs/run/back-up.md), [Harden a server](server/docs/security/harden-a-server.md) |
| **Security and privacy** | [What leaves your computer](server/docs/security/what-leaves-your-computer.md), [How secrets are stored](server/docs/security/how-secrets-are-stored.md), [How scanners are kept apart](server/docs/security/how-scanners-are-kept-apart.md), [Report a security problem](SECURITY.md) |
| **Fix a problem** | [Find your error message](server/docs/fix/find-your-error-message.md), [Run the doctor](server/docs/fix/run-the-doctor.md), [Sign-in](server/docs/fix/sign-in.md), [Get help](SUPPORT.md) |
| **Development and governance** | [Work on the code](server/docs/whats-new/work-on-the-code.md), [CONTRIBUTING.md](CONTRIBUTING.md), [GOVERNANCE.md](GOVERNANCE.md), [CHANGELOG.md](CHANGELOG.md), [ROADMAP.md](ROADMAP.md) |

## Ars0n Security Ecosystem

Ars0n Framework v2 is free, self-hosted, and works on its own. Here is what else we run:

| Site | What it is |
| --- | --- |
| [Ars0n Security](https://ars0nsecurity.com) | Veteran-owned, AI-native security firm for small and medium businesses. Web, API, cloud, and AI red teaming, secure code review, threat modeling, MCP/AI supply-chain reviews, and the [DREAM Initiative](https://ars0nsecurity.com/dream-initiative). |
| [rs0n.io](https://rs0n.io) | Free web security and attack surface scanners, SSRF and XSS payload references, CVE dossiers, REST API, and OAuth 2.1 MCP server. [Private OAST webhooks](https://rs0n.io/webhook) require a paid plan. |
| [rs0n.xyz](https://rs0n.xyz) | Free six-session [bug bounty workshop](https://rs0n.xyz/workshop) covering recon, manual testing, STRIDE threat modeling, and report writing. |
| [rs0n.win](https://rs0n.win) | Free community forum for bug bounty, AppSec, and security careers. |
| [rs0n.ai](https://rs0n.ai) | Cloud-hosted framework workflows for AI agents (under construction). |

Support development: [Buy Me a Coffee](https://www.buymeacoffee.com/rs0n.evolv3) &bull; Follow on [YouTube](https://www.youtube.com/@rs0n_live) (`@rs0n_live`), [LinkedIn](https://www.linkedin.com/company/ars0n-security/), and [X](https://x.com/ars0nsecurity) (`@ars0nsecurity`).

## License

Licensed under the **GNU General Public License v3.0 (GPL-3.0)**. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

<p align="center"><em>Copyright (C) 2025-2027 Ars0n Security</em></p>
