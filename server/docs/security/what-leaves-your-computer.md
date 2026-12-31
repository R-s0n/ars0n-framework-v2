---
title: What leaves your computer
type: concept
summary: Every outside service the app talks to, and when.
---

## What it is

Ars0n Framework v2 runs locally on your computer or on your own server with **zero telemetry, zero usage analytics, zero crash reporting, and zero background phone-home**. When the app sits idle and no scans or session keepers are running, it sends no outbound network requests.

All UI assets (React bundle, fonts, Bootstrap icons, all Docs pages, all 130 methodology lessons, and the entire Knowledge base) ship inside your local containers and work offline without external CDNs.

## Why it matters

Security researchers handle sensitive scope lists, private program findings, and authenticated target data. You should know every single external host the software can contact, what triggers each call, and how to stay silent when you want zero external queries.

## How it works in the app

The tables below list every outside network contact verified in the codebase and exactly when it happens.

### 1. Install, build, and HTTPS certificates (operator-initiated)

| External service | When it is contacted | What is sent |
| --- | --- | --- |
| `github.com` | Only when you run `git clone`, `git pull`, `update.sh`, `update.ps1`, or click external **Edit on GitHub** / **Report a mistake** links in your browser. | Standard Git fetch or browser navigation. |
| `ghcr.io` | Only when you pull prebuilt release images via `docker-compose.ghcr.yml`. | Docker image layer requests. |
| Docker Hub / Debian / Alpine / PyPI / Go proxy | Only when you build images from source with `build.ps1` or `build.sh`. | Standard container build fetches. |
| Let's Encrypt ACME | Only when you deploy a public VPS with `docker-compose.prod.yml` and Caddy TLS. | Your configured `ARS0N_DOMAIN` for certificate issuance and renewal. |

### 2. Go API (`server/`) outbound calls (only when you run that feature)

| External service | Trigger | What is sent |
| --- | --- | --- |
| `https://crt.sh` | Running **CTL** (Company root domains or Wildcard subdomain scraping). | Company name or wildcard domain query. |
| `https://api.certspotter.com` | Running **CTL** in the Wildcard workflow when `crt.sh` does not answer, or when you choose certspotter as the source. | Wildcard root domain (`northwind.example`), and your certspotter key if you set one. |
| `https://api.hackertarget.com`, `https://rapiddns.io`, `https://urlscan.io` | Running **Passive OSINT** in the Wildcard workflow. | Wildcard root domain (`northwind.example`). |
| `https://stat.ripe.net` | Running **Amass Intel** or **Metabigor** in the Company workflow, after the tool has found networks. | The number of each network (ASN). Not the company name or your target. |
| `https://data.iana.org/rdap/dns.json` | Running **Investigate** in the Company workflow (cached in memory for 24 hours). | Request for the public RDAP registry list. No target data. |
| Public RDAP registries and registrars (from the IANA list) | Running **Investigate** in the Company workflow, Phase 1 (Public records). | Each consolidated root domain name over HTTPS only, with no target headers or cookies. |
| `https://ipapi.co` | Running **Investigate** (once per unique IP), **Consolidate** in Company **Full attack surface**, or IP lookup during **Endpoint investigation**. | Discovered target IP addresses for ASN/location metadata. |
| `http://ip-api.com` | The same IP lookup during **Investigate** or **Endpoint investigation**, only when `ipapi.co` does not answer. This service has no HTTPS on its free plan, so the request is not encrypted. | One target IP address. |
| `1.1.1.1` and `8.8.8.8` | Running **IP and port scan**. While these two public servers answer, the scan knows that your connection still works and that a silent address is really not there. | An empty connection to port 443, a few times a second. No data. |
| `https://api.securitytrails.com` | Running **SecurityTrails** (only after you add your API key). | Organization/domain query and your SecurityTrails API key. |
| `https://api.shodan.io` | Running **Shodan CLI / API** (only after you add your API key). | Organization/domain search query and your Shodan API key. |
| `https://api.github.com` | Running **GitHub Recon Tools** (only after you add your token). The scanner container searches the code there, too. | A check of your GitHub token, the search term (company name or root domain) and the token itself. |
| `https://api.platform.censys.io` | Running **Censys** (only after you add your API key). | Certificate organization query, your Censys access token and your organization ID. |
| `https://api.hackerone.com` | Running **HackerOne** scope import or **Slowburn** (only after you add your HackerOne credentials). | Program handle or program list query and your HackerOne API credentials. |
| `https://api.rs0n.io` (or your chosen OOB provider) | Only if you configure **Settings > OOB and webhooks** (`rs0n.io`, Webhook.site, Interactsh, Burp Collaborator, or Custom) and test, sync, or run blind OOB scans. | Collector sync/poll requests and your configured OOB auth header or API key. |
| User-supplied URL | Only when an `admin` pastes a URL into **Settings > Data > Import from URL**. | One `GET` request to fetch that `.rs0n` file (SSRF-checked to block private/IMDS IPs). |

### 3. Scanner containers, Session Keeper, Extension, and AI assistants

- **Passive scanner containers (`scanner-net`):** When you explicitly start `subfinder`, `assetfinder`, `gau`, `waybackurls`, `amass`, `metabigor`, `github-recon`, or `cloud_enum`, those binaries query public OSINT datasets, web archives (such as Wayback Machine, Common Crawl, URLScan), GitHub API (with your key), public cloud storage endpoints (AWS, Azure, GCP), or public DNS resolvers for your target domain.
- **Active scanner containers (`scanner-net`):** When you start active probes, crawlers, fuzzers, or vector scanners (`httpx`, `naabu`, `shuffledns`, `katana`, `gospider`, `ffuf`, `nuclei`, `arjun`, `x8`, and URL vector tools), traffic goes directly to your authorized target hosts (plus the internal `oracle:8000` canary inside Docker).
- **Nuclei callback servers:** Some Nuclei templates prove a blind bug by making the target call back to a server. By default Nuclei registers with ProjectDiscovery's public servers (`oast.pro`, `oast.live`, `oast.site`, `oast.online`, `oast.fun`, `oast.me`), and the callbacks of your target arrive there. To avoid that, set your own server in the Nuclei settings, or turn on **Disable Interactsh (no OAST)**; blind bugs are then not tested. XSS tools use the same servers only if you turn on their out-of-band option.
- **Google dorking and Reverse Whois:** These open `google.com`, `viewdns.info` or `whoxy.com` in your own browser with the company name or search text. The framework itself does not call them.
- **Session Keeper (`keeper-egress-net`):** Only contacts hosts in scope, the domain of your target and hosts for signing in, enforced fail-closed by `egressProxy.mjs`.
- **Chrome extension (`extension/`):** Sends captured traffic **only** to the Ars0n Framework URL you paired (`http://localhost` or your own HTTPS server). Zero third-party servers.
- **MCP AI assistants:** `mcp-server` itself sends nothing to external AI companies. If you connect an AI client (such as Claude Code, Antigravity, Cursor, or Claude Desktop), any scan results or docs you let that client read are sent by your client to its configured LLM provider under your own account terms.

## Related pages

- [How secrets are stored](./how-secrets-are-stored.md)
- [How scanners are kept apart](./how-scanners-are-kept-apart.md)
- [What the extension can see](./what-the-extension-can-see.md)
- [Test only what you may](../start/test-only-what-you-may.md)
