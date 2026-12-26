---
title: What Ars0n Framework does
type: concept
summary: The three workflows, what the app runs for you and what stays on your computer.
---

## What it is

Ars0n Framework v2 is a free, self-hosted, GPL-3.0 bug bounty reconnaissance and web application testing workbench. It wraps 50+ open-source security scanners inside isolated Docker containers, saves every result in a local PostgreSQL 18.6 database, and connects your browser, your scanners, and your AI assistant through one workspace.

The framework is not built to replace manual bug bounty hunting with AI. It pairs three strengths side by side:

- **You (human creativity):** Choosing targets, spotting business logic flaws, chaining unexpected bugs, and deciding what deserves deep manual work.
- **Automated scanners (speed):** Running 50+ battle-tested open-source tools in isolated containers for subdomain enumeration, HTTP probing, crawling, parameter discovery, and canary-verified vulnerability checks.
- **AI assistants (structure and orchestration):** Connecting over the built-in 163-tool Model Context Protocol (MCP) server with 20 methodology-anchored agent roles to turn unstructured recon into structured next steps.

## Why it matters

Most hunters repeat the same setup work on every target: installing dozens of tools, keeping dependencies from clashing, merging plain-text outputs, keeping test sessions logged in, and deciding which hosts are worth testing first. Ars0n Framework runs those steps in one repeatable pipeline so you spend your time testing real targets instead of babysitting scripts.

Everything stays under your control:

- **Your data stays on your machine or your own server.** Scan results, screenshots, notes, and encrypted API keys live in your PostgreSQL database and local Docker volumes.
- **No telemetry or usage tracking.** The app never sends analytics home. See [What leaves your computer](../security/what-leaves-your-computer.md) for the complete list of external services invoked when you run scans.
- **Built-in guidance offline.** Every step includes methodology help, known errors, and a vendored Knowledge base right inside the app.

## How it works in the app

![Ars0n Framework workspace showing the workflow rail, nested parent path, and tool cards](../images/tour-workspace.png)

The workspace is organized around three structured workflows, plus custom workflows you can clone and edit:

1. **Company workflow:** Start from an organization name (such as `Northwind Group`). Discover ASNs, IP ranges, live on-prem web servers, root domains, and cloud assets, then open child Wildcard or URL workflows directly from what you find.
2. **Wildcard workflow:** Start from a wildcard scope (such as `*.northwind.example`). Collect subdomains from passive sources, DNS enumeration, brute force, and JavaScript crawling across three consolidation rounds, capture metadata and screenshots, and rank live servers by ROI score.
3. **URL workflow:** Start from a single web app or API (such as `https://app.northwind.example`). Capture authenticated browser traffic with the Chrome extension, keep short-lived tokens alive with the headless session keeper, map endpoints and hidden parameters, replay modified requests, run canary-verified attack tools, and track STRIDE threats.

Ars0n Framework is built by Harrison Richardson (`rs0n`) and [Ars0n Security](https://ars0nsecurity.com). The wider ecosystem includes free web scanners and private OAST webhooks at [rs0n.io](https://rs0n.io), a free six-session bug bounty workshop at [rs0n.xyz](https://rs0n.xyz), and the free community forum at [rs0n.win](https://rs0n.win).

## Related pages

- [Test only what you may](./test-only-what-you-may.md)
- [Which workflow do I need?](./which-workflow-do-i-need.md)
- [Install](./install.md)
- [A tour of the app](./a-tour-of-the-app.md)
