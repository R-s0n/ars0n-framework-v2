<h1 align="center">
Ars0n Framework v2
</h1>

<p align="center">
  <a href="#about">About</a> •
  <a href="#download-and-install">Download & Install</a> •
  <a href="#updating">Updating</a> •
  <a href="#getting-started">Getting Started</a> •
  <a href="#workflows">Workflows</a> •
  <a href="#mcp-server-ai-assistant-integration">MCP Server</a> •
  <a href="#remote-access-and-self-hosting">Self-Hosting</a> •
  <a href="#documentation">Docs</a> •
  <a href="#ars0n-security-ecosystem">Ecosystem</a> •
  <a href="#troubleshooting">Troubleshooting</a> •
  <a href="#frequently-asked-questions">FAQs</a> •
  <a href="https://www.youtube.com/@rs0n_live" target="_blank">YouTube</a> •
  <a href="https://www.linkedin.com/in/harrison-richardson-rs0n-7a55bb158/" target="_blank">LinkedIn</a> •
  <a href="https://rs0n.win" target="_blank">Community</a>
</p>

<p align="center">
    <em>v2.0.0-rc.1 Out Now! (GPL-3.0 Open Source)</em>
</p>

<div align="center"><img src="docs/images/ai-native.png" alt="three pillars of the framework" width="600"></div>

<p align="center">If you haven't been keeping up with my progress on the tool, v2.0 ships a hardened, full-featured release including a 161-tool MCP server (Streamable HTTP + OAuth 2.1 + legacy SSE) that lets an AI agent (or team of agents) do anything a researcher can through the UI, backed by multi-user RBAC, an isolated Docker Execution Broker, and 50+ containerized security tools. I want to be super clear, though: THIS TOOL IS NOT DESIGNED TO REPLACE MANUAL BUG BOUNTY HUNTING WITH AI! Instead, my framework is designed to allow a human researcher to work seamlessly with both an AI system and a wide range of open-source tools, leveraging each for their specific advantages.</p>

<p align="center">I've spent a lot of time meeting and chatting with successful bug hunters now that AI has become a central part of everyone's workflow. The consistent thread I saw was that the most successful hunters have a deep understanding of the strengths and weaknesses of AI, automated tools, and humans. Using this deep understanding, those successful researchers break down their bug hunting methodology into thousands of individual steps and, based on what is needed, identify whether it is best solved by a human, AI, or an automated tool.</p>

<p align="center">~ Human creativity will always be the key to success. Humans have the unique ability to come up with ideas that have never been thought of before. This is the "secret sauce", and AI hunting hasn't changed that. If you're doing the same thing everyone else is doing, you'll find the same bugs everyone else is finding.</p>

<p align="center">~ AI, specifically LLMs, excel in two areas: converting unstructured data to structured data and building dynamic automated workflows that include complex decision-making. The framework's MCP server includes 161 tools and 20 methodology-anchored agent roles to facilitate that process, as well as an "Education Layer" that provides your AI system with the knowledge of an experienced hunter.</p>

<p align="center">~ And finally, when you have a repetitive task that needs to be done fast, we pass those over to one of 50+ battle-tested open-source scanning tools running in isolated containers.</p>

<p align="center">This combination is what successful bug bounty hunters are doing today. My goal is to make a clear path for beginners to start hunting in the same way, as soon as possible!</p>

<p align="center">My full bug bounty hunting methodology built into a single framework! Automate the most common bug bounty hunting workflows and <em>Earn While You Learn</em>!</p>

<div align="center">
  <em><b>Watch This Video First&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;Watch This Video Second</b></em>
</div>

<div align="center">
  <a href="https://www.youtube.com/watch?v=Kw1tPiVxBTg">
    <img src="docs/images/journey.png" width="250px" alt="Youtube Thumbnail" style="border-radius: 12px;">
  </a>&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
  <a href="https://www.youtube.com/watch?v=4UcyfLk5TYw">
    <img src="docs/images/update.png" width="250px" alt="Youtube Thumbnail" style="border-radius: 12px;">
  </a>
</div><br>

<p align="center">The goal of this tool is to eliminate the barrier of entry for bug bounty hunting. My hope is that someone can pick up this tool and start hunting on day one of their AppSec journey.</p>

<h4 align="center">
Did you know that over 95% of scientists believe there is a direct correlation between the amount of coffee I drink and how quickly I can build new features? Crazy, right?! Well, now you can test their hypothesis and Buy Me a Coffee through this fancy button!!
<br>
<br>
<a href="https://www.buymeacoffee.com/rs0n.evolv3" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/default-orange.png" alt="Buy Me A Coffee" height="41" width="174"></a>
</h4>

## About

Howdy! My name is Harrison Richardson, or `rs0n` (arson) when I want to feel cooler than I really am. The code in this repository started as a small collection of scripts to help automate many of the common bug bounty hunting processes I found myself repeating. Over time, I built these scripts into an open-source framework that helped thousands of people around the world begin their bug bounty hunting journey.

However, the first implementation of the framework had a wide range of issues. The majority of the problems were a result of the tool never being designed with the intent of being shared as an open-source project. So I got to work on a version 2 that would solve these problems and bring my vision to life!

<img src="docs/images/full.png" alt="screenshot of framework" align="center">

**The Ars0n Framework v2** is designed to let people start REAL bug bounty hunting against actual targets on day one! The framework wraps 50+ widely used bug bounty hunting tools in isolated Docker containers, stores all results in PostgreSQL 18.6, and guides researchers through a structured methodology from initial company recon through active URL testing.

Each section also includes a "Help Me Learn!" dropdown with a lesson plan explaining what stage of the methodology you are at, what you are trying to achieve, and most importantly the "Why?" behind it.

My hope is that this modular framework will act as a canvas to help share what I've learned over my career with the next generation of Security Engineers! Trust me, we need all the help we can get!!

The framework is built by [Ars0n Security](https://ars0nsecurity.com). The [rest of the ecosystem](#ars0n-security-ecosystem) includes free scanners, a free bug bounty workshop, and a community forum.

<p align="center"><b>Demo Videos</b></p>

<div align="center">
  <a href="https://www.youtube.com/watch?v=u-yPpd0UH8w">
    <img src="docs/images/thumbnail.png" width="250px" alt="Youtube Thumbnail" style="border-radius: 12px;">
  </a>&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
  <a href="https://www.youtube.com/watch?v=kAO0stO-hBg">
    <img src="docs/images/thumbnail2.png" width="250px" alt="Youtube Thumbnail" style="border-radius: 12px;">
  </a>
</div><br>

<p align="center"><b>The Ars0n Framework v2 Includes All These Tools And More!</b></p>

<p align="center">
    <a href="https://github.com/owasp-amass/amass">Amass</a> - Advanced attack surface mapping and asset discovery tool for security research<br>
    <a href="https://github.com/projectdiscovery/subfinder">Subfinder</a> - Fast and reliable subdomain enumeration tool with multiple data sources<br>
    <a href="https://github.com/aboul3la/Sublist3r">Sublist3r</a> - Fast subdomain enumeration tool using various search engines and data sources<br>
    <a href="https://github.com/tomnomnom/assetfinder">Assetfinder</a> - Find assets related to a domain using various data sources and APIs<br>
    <a href="https://github.com/projectdiscovery/httpx">Httpx</a> - Fast and multi-purpose HTTP toolkit for web reconnaissance and scanning<br>
    <a href="https://github.com/jaeles-project/gospider">GoSpider</a> - Fast web spider written in Go for crawling and extracting URLs<br>
    <a href="https://github.com/nsonaniya2010/SubDomainizer">Subdomainizer</a> - Advanced subdomain enumeration tool with multiple discovery methods<br>
    <a href="https://github.com/digininja/CeWL">CeWL</a> - Custom wordlist generator that spiders websites to create targeted wordlists<br>
    <a href="https://github.com/projectdiscovery/shuffledns">ShuffleDNS</a> - Mass DNS resolver with wildcard filtering and validation capabilities<br>
    <a href="https://github.com/projectdiscovery/nuclei">Nuclei</a> - Fast and customizable vulnerability scanner with extensive template library<br>
    <a href="https://github.com/projectdiscovery/katana">Katana</a> - Fast and powerful web crawler for discovering hidden endpoints and content<br>
    <a href="https://github.com/ffuf/ffuf">FFuf</a> - Fast web fuzzer with support for multiple protocols and advanced filtering<br>
    <a href="https://github.com/lc/gau">GAU</a> - Get All URLs tool that fetches known URLs from various historical data sources<br>
    <a href="https://github.com/pdiscoveryio/ctl">CTL</a> - Certificate Transparency Log tool for discovering subdomains from SSL certificates<br>
    <a href="https://github.com/projectdiscovery/dnsx">DNSx</a> - Fast and multi-purpose DNS toolkit for running multiple DNS queries<br>
    <a href="https://github.com/initstring/cloud_enum">Cloud Enum</a> - Multi-cloud OSINT tool for enumerating public resources in AWS, Azure, and Google Cloud<br>
    <a href="https://github.com/j3ssie/metabigor">Metabigor</a> - OSINT tool for network intelligence gathering including ASN and IP range discovery<br>
    <a href="https://github.com/gwen001/github-search">GitHub Recon</a> - GitHub reconnaissance tool for discovering organization mentions and domain patterns<br>
    <a href="https://github.com/projectdiscovery/naabu">Naabu</a> - Fast port scanner for discovering open ports and services<br>
    <a href="https://github.com/whoxy/whoxy">Reverse Whois</a> - Reverse WHOIS lookup using Whoxy to find domains registered by the same entity<br>
    <a href="https://securitytrails.com">SecurityTrails</a> - Comprehensive DNS, domain, and IP data provider for digital asset discovery<br>
    <a href="https://censys.io">Censys</a> - Internet-wide scanning platform for discovering and monitoring assets<br>
    <a href="https://shodan.io">Shodan</a> - Search engine for internet-connected devices and services<br>
    <a href="https://github.com/tomnomnom/waybackurls">waybackurls</a> - Fetches historical URLs for a host from the Wayback Machine<br>
    <a href="https://github.com/GerbenJavado/LinkFinder">LinkFinder</a> - Extracts endpoints and paths out of JavaScript files<br>
    <a href="https://github.com/brosck/mantra">Mantra</a> - Hunts for API keys and credentials leaked in JavaScript and source<br>
    <a href="https://github.com/trufflesecurity/trufflehog">TruffleHog</a> - Finds and verifies leaked secrets across code, git history, and files<br>
    <a href="https://github.com/hannob/snallygaster">Snallygaster</a> - Scans for sensitive files accidentally exposed on web servers<br>
    <a href="https://github.com/arthaud/git-dumper">git-dumper</a> - Reconstructs a source tree from an exposed .git directory<br>
    <a href="https://github.com/internetwache/GitTools">GitTools</a> - Finds, dumps, and extracts exposed .git repositories<br>
    <a href="https://github.com/s0md3v/Arjun">Arjun</a> - Discovers hidden HTTP parameters in the query, body, and headers<br>
    <a href="https://github.com/Sh1Yo/x8">x8</a> - Fast hidden-parameter discovery written in Rust<br>
    <a href="https://github.com/hahwul/dalfox">Dalfox</a> - Fast parameter-aware XSS scanner and verifier<br>
    <a href="https://github.com/Asperis-Security/xssFuzz">xssFuzz</a> - Reflected-XSS fuzzer for probing injection contexts<br>
    <a href="https://github.com/fcavallarin/domdig">domdig</a> - Headless-Chrome DOM XSS scanner for client-side bugs<br>
    <a href="https://github.com/sqlmapproject/sqlmap">sqlmap</a> - Automated SQL injection detection and database takeover<br>
    <a href="https://github.com/r0oth3x49/ghauri">Ghauri</a> - Automated SQL injection detection and exploitation<br>
    <a href="https://github.com/eslam3kl/SQLiDetector">SQLiDetector</a> - Lightweight SQL injection detector via error signatures<br>
    <a href="https://github.com/commixproject/commix">Commix</a> - Automated command injection discovery and exploitation<br>
    <a href="https://github.com/vladko312/SSTImap">SSTImap</a> - Server-side template injection detection and exploitation<br>
    <a href="https://github.com/Hackmanit/TInjA">TInjA</a> - Template injection analyzer for server- and client-side engines<br>
    <a href="https://github.com/hansmach1ne/LFImap">LFImap</a> - Local file inclusion discovery and exploitation<br>
    <a href="https://github.com/Chocapikk/LFIHunt">LFIHunt</a> - Local file inclusion hunting and exploitation helper<br>
    <a href="https://github.com/swisskyrepo/SSRFmap">SSRFmap</a> - Automated SSRF exploitation across known sinks<br>
    <a href="https://github.com/0xacb/recollapse">REcollapse</a> - Input-normalization fuzzer for SSRF, open-redirect, and bypass primitives<br>
    <a href="https://github.com/sAjibuu/Upload_Bypass">Upload_Bypass</a> - File-upload restriction bypass testing<br>
    <a href="https://github.com/edoardottt/pphack">pphack</a> - Client-side prototype pollution scanner<br>
    <a href="https://github.com/ticarpi/jwt_tool">jwt_tool</a> - JWT analysis, tampering, and attack toolkit<br>
    <a href="https://github.com/devploit/nomore403">nomore403</a> - Bypasses 401/403 responses with header, path, and method tricks<br>
    <a href="https://github.com/ivan-sincek/forbidden">forbidden</a> - Access-control bypass tester for forbidden endpoints<br>
    <a href="https://github.com/Hackmanit/Web-Cache-Vulnerability-Scanner">Web Cache Vulnerability Scanner</a> - Detects web cache poisoning and deception<br>
    <a href="https://github.com/omranisecurity/CacheBoom">CacheBoom</a> - Web cache poisoning discovery and verification<br>
    <a href="https://github.com/hahwul/smugglex">smugglex</a> - HTTP request smuggling detection<br>
    <a href="https://github.com/neex/http2smugl">http2smugl</a> - HTTP/2 request smuggling detection<br>
    <a href="https://github.com/dolevf/graphw00f">graphw00f</a> - Fingerprints the GraphQL engine behind an endpoint<br>
    <a href="https://github.com/dolevf/graphql-cop">graphql-cop</a> - Audits GraphQL endpoints for common misconfigurations<br>
    <a href="https://github.com/nikitastupin/clairvoyance">Clairvoyance</a> - Recovers a GraphQL schema when introspection is disabled<br>
</p>

## Download and Install

This framework consists of 58 isolated Docker containers orchestrated via Docker Compose. You can install using **prebuilt GHCR multi-arch images** (fastest, 2-5 minutes once a `v2.x` release tag is published) or **build from source** locally using the sequential build scripts.

*HINT: If you get a Docker error, the problem is usually with Docker configuration or resources, not the framework. Run `node scripts/doctor.mjs` to diagnose common issues automatically.*

### Option A: Fast Install via Prebuilt GHCR Images (2-5 Minutes)

For published `v2.x` releases (`linux/amd64` and `linux/arm64`), pull the signed prebuilt container images instead of compiling all 57 buildable images locally:

```bash
git clone https://github.com/R-s0n/ars0n-framework-v2.git
cd ars0n-framework-v2
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml pull
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml up -d
```

#### Lightweight Resource Profiles (4-8 GB RAM Machines)

If you want to run fewer idle containers on a laptop or smaller VPS, combine with `docker-compose.profiles.yml`:

```bash
# Core UI, API, DB, MCP, Broker, Session Keeper, and Oracle only (8 containers)
docker compose -f docker-compose.yml -f docker-compose.profiles.yml up -d

# Core + Recon scanners (subfinder, httpx, nuclei, katana, ffuf, waf-probe, etc.)
docker compose -f docker-compose.yml -f docker-compose.profiles.yml --profile recon up -d

# Core + Active Vector scanners (dalfox, sqlmap, commix, sstimap, etc.)
docker compose -f docker-compose.yml -f docker-compose.profiles.yml --profile vectors up -d

# Full stack (all 58 containers)
docker compose -f docker-compose.yml -f docker-compose.profiles.yml --profile full up -d
```

If a scanner container is stopped, `docker-broker` automatically starts it on demand when you launch that tool (as long as its image is pulled or built locally).

### Option B: Build from Source

Clone the repository or download the latest release archive from [GitHub Releases](https://github.com/R-s0n/ars0n-framework-v2/releases), then build sequentially using the provided OS script:

#### Windows (PowerShell)

```powershell
git clone https://github.com/R-s0n/ars0n-framework-v2.git
cd ars0n-framework-v2
powershell -ExecutionPolicy Bypass -File build.ps1
```

#### macOS / Linux

```bash
git clone https://github.com/R-s0n/ars0n-framework-v2.git
cd ars0n-framework-v2
chmod +x build.sh && ./build.sh
```

> **Always build with `build.ps1` or `build.sh`, never raw `docker compose up -d --build`.** A cold parallel build compiles ~57 images at once, and Docker 29's containerd image store races when two builds export at the same time (`image "...": already exists` or `failed to prepare extraction snapshot ... parent snapshot does not exist`); heavy parallel compiles can also hit BuildKit `context deadline exceeded`. These are concurrency races, not hardware limits, and `COMPOSE_PARALLEL_LIMIT` does not throttle builds. The build scripts compile the 5 shared internal base images (`docker/_bases/`) first and then build each service one at a time, retrying transient failures without pruning your host's global build cache. Cached layers make subsequent runs fast.

### First-Run Admin Account Setup (`/setup`)

Ars0n Framework v2 includes built-in authentication (Argon2id passwords, Passkeys, TOTP MFA, and multi-user RBAC) on both localhost and remote VPS deployments. On first boot with an empty database:

1. Grab the one-time setup bootstrap token from the `api` container logs:
   ```bash
   docker logs ars0n-framework-v2-api-1 2>&1 | grep -i bootstrap
   ```
2. Open `http://localhost/setup` in your browser, paste the bootstrap token, and create your initial admin account.
3. Verify stack health at any time with:
   ```bash
   node scripts/doctor.mjs
   ```

## Updating

The framework includes update scripts that bring you to the latest release from any previous version. Your scan data, API keys, user accounts, and settings live in persistent Docker volumes (`postgres_data`, `temp_data`, `session_keeper_ipc`, `mcp_exports`) and are preserved automatically.

### Windows

```powershell
powershell -ExecutionPolicy Bypass -File update.ps1
```

### macOS / Linux

```bash
chmod +x update.sh
./update.sh
```

### What the update does

1. Detects your PostgreSQL major version and automatically performs a `pg_dump` backup and migration if upgrading from PostgreSQL 14-17 to PostgreSQL 18.6
2. Backs up customized `docker-compose.yml` and `wordlists`
3. Pulls the latest release code via git
4. Rebuilds updated containers sequentially
5. Starts the stack and applies SQL schema migrations automatically on `api` startup

See [docs/UPGRADING.md](docs/UPGRADING.md) for GHCR upgrades, pre-2.0 migration notes, and rollback steps.

## Getting Started

Once you have signed into Ars0n Framework v2, you have three quick ways to start hunting:

### Option 1: Create a New Scope Target

**Best for:** Starting fresh reconnaissance or URL testing on an authorized target.

1. **Choose Target Type:**
   - **Company:** Assets owned by an organization (e.g., "Acme Corp")
   - **Wildcard:** Subdomains under a root domain (e.g., `*.example.com`)
   - **URL:** Deep testing against a specific web application or API (e.g., `https://app.example.com`)
2. **Configure Visibility & Scope Rules:** Set target visibility (`private`, `team`, or `shared` for multi-user instances) and configure scope rules and any required bug bounty attribution header.
3. **Begin Hunting:** Launch individual tools, run automated workflows, or drive the framework through your AI assistant over MCP.

### Option 2: Import Existing Scan Data

**Best for:** Learning from pre-scanned data or resuming previous sessions.

#### Import from File:
1. Download a `.rs0n` file (such as those in the [scan data repository](https://github.com/R-s0n/ars0n-framework-v2-scan-data))
2. Click "Import Scan Data" in the interface
3. Select "Upload File" and choose your `.rs0n` file

#### Import from URL:
1. Click "Import Scan Data" -> "Import from URL"
2. Paste a raw `.rs0n` URL such as:
   ```
   https://github.com/R-s0n/ars0n-framework-v2-scan-data/raw/refs/heads/main/Grammarly/rs0n-export-2025-07-27T18-19-17.rs0n
   ```

### Option 3: Use Pre-Scanned Data for Learning

The [Ars0n Framework v2 Scan Data Repository](https://github.com/R-s0n/ars0n-framework-v2-scan-data) provides real-world exports so beginners can explore subdomain discovery, attack surface mapping, ROI prioritization, and vulnerability triage without waiting for scans to finish.

## Workflows

Ars0n Framework v2 supports three end-to-end workflows aligned with rs0n's bug bounty methodology:

### Company Workflow

**Objective:** Discover and map all digital assets owned by an organization (both on-prem and cloud).

1. **ASN (On-Prem) Network Ranges:** Amass Intel and Metabigor discover ASNs and IP blocks.
2. **Discover Live Web Servers (On-Prem):** Naabu port scanning and live HTTP/HTTPS validation.
3. **Root Domain Discovery (No API Key):** Google dorking, Certificate Transparency (CTL), and Reverse Whois.
4. **Root Domain Discovery (API Key):** SecurityTrails, GitHub Recon, Shodan, and Censys.
5. **Consolidate Root Domains:** Deduplicate domains and promote them directly into Wildcard targets.
6. **Cloud Asset Enumeration (DNS):** Amass Enum, DNSx, and Cloud Enum across AWS, Azure, and GCP.

### Wildcard Workflow

**Objective:** Enumerate all subdomains under a root domain and rank the highest-ROI targets for manual testing.

1. **Amass Enum & Subdomain Scraping:** Amass, Sublist3r, Assetfinder, GAU, CTL, and Subfinder.
2. **Consolidation & Live Web Servers (Rounds 1-3):** Deduplicate subdomains and validate live HTTP/HTTPS servers via Httpx.
3. **Brute-Force:** CeWL custom wordlists + ShuffleDNS mass DNS resolution.
4. **JavaScript & Link Discovery:** GoSpider and Subdomainizer crawl live apps for hidden subdomains and endpoints.
5. **Decision Point - ROI Analysis:** Captures screenshots, metadata (technologies, security headers, TLS details, DNS records), and computes an **ROI score** so you know where to spend your manual testing time first.

### URL Workflow

**Objective:** Deep, authenticated application mapping, behavioral profiling, and targeted vulnerability assessment against a specific web app or API.

1. **Manual Crawl & Auth Recording (Chrome Extension):** Pair the Manifest V3 Chrome extension (`extension/`) with one click to capture in-scope requests, responses (with opt-in Deep Capture), and login flows. See [docs/AUTHENTICATED_SCANNING.md](docs/AUTHENTICATED_SCANNING.md).
2. **Durable Session Keeper (`session-keeper`):** Keeps short-lived OAuth/JWT access tokens refreshed automatically inside an isolated headless Chromium container with fail-closed scope and SSRF egress filtering.
3. **Endpoint Discovery & Consolidation:** Combine Katana, GAU, waybackurls, LinkFinder, FFuf, Arjun, and x8 into a unified endpoint and parameter inventory.
4. **WAF & Rate-Limit Behavioral Probe:** Profile WAF rules and rate limits safely (with dry-run preview) before running active checks.
5. **Request Repeater & Multi-Step Flow Builder:** Inspect captured traffic, replay modified raw HTTP requests with full version history, and chain multi-step stateful flows.
6. **Canary-Verified Vulnerability Vector Scanners:** Run 15+ specialized vector families (XSS via Dalfox/domdig/xssFuzz, SQLi via sqlmap/Ghauri/SQLiDetector, CMDi & SSTI via Commix/SSTImap/TInjA, LFI via LFImap/LFIHunt, SSRF & Open Redirect via SSRFmap/REcollapse, Web Cache via WCVS/CacheBoom, Request Smuggling via smugglex/http2smugl, Access Bypass via nomore403/forbidden, GraphQL via graphw00f/graphql-cop/Clairvoyance, Sensitive Leaks via Mantra/TruffleHog/Snallygaster, Exposed `.git` via git-dumper/GitTools, JWT analysis via jwt_tool, Prototype Pollution via pphack, and Upload Bypass). Every active vector scan validates against the internal `oracle` canary container so broken tools never produce false-clean verdicts.
7. **STRIDE Threat Modeling & Education Layer:** Built-in STRIDE notes, "Help Me Learn!" guides, attack playbooks, and a vendored bug bounty knowledge base.

## MCP Server (AI Assistant Integration)

Ars0n Framework v2 ships with a **Model Context Protocol (MCP) server** exposing **161 tools** and **20 methodology-anchored agent roles** to AI assistants (Antigravity, Claude Code, Cursor, Claude Desktop, and other MCP clients).

### Transports and Auth

- **Streamable HTTP (recommended):** `http://127.0.0.1:3001/mcp` (or `https://your-domain.example/mcp` in production)
- **Legacy SSE:** `http://127.0.0.1:3001/sse`
- **OAuth 2.1 Discovery (RFC 9728 / PKCE S256):** `/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server`
- **Scoped Access:** Supports OAuth 2.1 and revocable UI-minted `ars0n_mcp_...` Bearer tokens with `mcp:read`, `mcp:hunt`, and `mcp:secrets` scopes, per-target RBAC enforcement, SQL auth-table denylist, and untrusted recon prompt-injection boundaries.
- **Health check:** `curl http://127.0.0.1:3001/health` reports the live version and actual runtime registered tool count (`161`).

### Quick Connect Examples

Claude Code (Streamable HTTP, local):
```bash
claude mcp add --transport http ars0n-framework http://127.0.0.1:3001/mcp
```

Claude Code (Remote HTTPS with automatic OAuth 2.1 login):
```bash
claude mcp add --transport http ars0n-framework https://your-domain.example/mcp
```

Stdio-only clients (Claude Desktop via pinned `mcp-remote`):
```json
{
  "mcpServers": {
    "ars0n-framework": {
      "command": "npx",
      "args": [
        "-y",
        "--before=2026-10-15T00:00:00Z",
        "mcp-remote@0.1.38",
        "http://127.0.0.1:3001/mcp"
      ]
    }
  }
}
```

See [docs/MCP_GUIDE.md](docs/MCP_GUIDE.md) for full scope tables, OAuth 2.1 setup, `GOAL_GATE`, agent roles, and environment variables.

## Remote Access and Self-Hosting

Ars0n Framework v2 is built to run both locally (`http://localhost`) and on a cloud VPS behind HTTPS (`https://your-domain.example`):

- **Unified Authentication & RBAC:** Every instance requires login (Argon2id, Passkeys, TOTP MFA) with invite-only multi-user collaboration and per-target ACLs.
- **Isolated Docker Socket:** The Go `api` container never mounts `/var/run/docker.sock`. Only `docker-broker` on `control-net` (`internal: true`) talks to Docker behind an allowlist policy engine.
- **Automatic HTTPS Overlay (`docker-compose.prod.yml`):** Adds Caddy with Let's Encrypt TLS 1.2+/1.3, HSTS, CSP, removes cleartext port bindings, enforces an external 32-byte `ARS0N_MASTER_KEY`, strong `DB_PASSWORD`, and `ARS0N_BROKER_TOKEN`, and enables authenticated remote MCP over HTTPS.

Quick VPS launch:
```bash
export ARS0N_DOMAIN=ars0n.example.com
export ARS0N_MASTER_KEY=$(openssl rand -hex 32)
export ARS0N_BROKER_TOKEN=$(openssl rand -hex 32)
export DB_PASSWORD=$(openssl rand -hex 24)
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d
```

Read [docs/SELF_HOSTING.md](docs/SELF_HOSTING.md) for the complete VPS hardening checklist, including AWS/DO IMDSv2 hop limits and `DOCKER-USER` scanner egress firewall rules.

## Documentation

| Guide / Policy | What It Covers |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | 4-network segmentation, Docker Execution Broker, Auth/RBAC, Master KEK vault, Canary Oracle, supply-chain hardening. |
| [docs/SELF_HOSTING.md](docs/SELF_HOSTING.md) | VPS deployment with `docker-compose.prod.yml` + Caddy TLS, required secrets, IMDSv2 & `DOCKER-USER` firewall rules. |
| [docs/UPGRADING.md](docs/UPGRADING.md) | `update.sh`/`update.ps1`, PostgreSQL 14-17 to 18.6 migration, GHCR upgrades, pre-2.0 migration, rollback. |
| [docs/MCP_GUIDE.md](docs/MCP_GUIDE.md) | 161 MCP tools, Streamable HTTP `/mcp`, OAuth 2.1, scoped Bearer tokens, 20 agent roles, `GOAL_GATE`. |
| [docs/AUTHENTICATED_SCANNING.md](docs/AUTHENTICATED_SCANNING.md) | Chrome Extension 1-click pairing, opt-in Deep Capture, Auth Flow Recording, durable `session-keeper`. |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Running all 8 test suites, `bump-version.mjs`, `package-extension.mjs`, `release-audit.mjs`, adding scanners. |
| [extension/CHROMEWEBSTORE.md](extension/CHROMEWEBSTORE.md) | Chrome Extension permissions, privacy disclosure, and deterministic packaging. |
| [SECURITY.md](SECURITY.md) | Coordinated vulnerability disclosure policy and security architecture summary. |
| [CONTRIBUTING.md](CONTRIBUTING.md) & [GOVERNANCE.md](GOVERNANCE.md) | Pure GPL-3.0 licensing, Year 1 solo-maintainer PR policy, and Year 2 community PR roadmap. |
| [SUPPORT.md](SUPPORT.md) | Where to ask questions (GitHub Discussions, [rs0n.win](https://rs0n.win), structured bug reports). |
| [CHANGELOG.md](CHANGELOG.md) & [ROADMAP.md](ROADMAP.md) | Release history and upcoming milestones. |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | Upstream licenses and attributions for all integrated security tools. |

## Troubleshooting

Run the diagnostic script first whenever something looks wrong:

```bash
node scripts/doctor.mjs
```

### Common Fixes

- **Docker not installed or Compose v1:** Install Docker Desktop (Windows/macOS) or Docker Engine + `docker-compose-plugin` (Linux). The scripts require Docker Compose v2 (`docker compose`, not legacy `docker-compose`).
- **Port 80 already in use:** Stop the conflicting web server or remap `nginx` in a local override file (for example `"8080:80"`).
- **Parallel build errors (`image already exists`, `parent snapshot does not exist`, `context deadline exceeded`):** Never run `docker compose up -d --build`. Run `./build.sh` (macOS/Linux) or `.\build.ps1` (Windows) instead.
- **Docker Hub rate limit (`429 toomanyrequests`):** Run `docker login` and re-run the build script, or pull prebuilt images via `docker-compose.ghcr.yml`.
- **Database starting up / connection refused:** Wait 15-30 seconds for PostgreSQL 18.6 health checks, then inspect `docker logs ars0n-framework-v2-db-1`.
- **Lost bootstrap setup token:** Restart `api` while the `users` table is empty (`docker compose restart api`) or set `ARS0N_BOOTSTRAP_TOKEN` in `.env` and check `docker logs ars0n-framework-v2-api-1`.
- **Low RAM / disk space:** Allocate at least 8 GB RAM in Docker Desktop or run a lighter tier with `docker-compose.profiles.yml` (`--profile recon` or core-only).

### Getting Help

- **Installation, Docker, or general questions:** Open a thread in [GitHub Discussions](https://github.com/R-s0n/ars0n-framework-v2/discussions) or the [rs0n.win](https://rs0n.win) community forum.
- **Reproducible bugs or scanner tool updates:** File an issue using the structured templates under [GitHub Issues](https://github.com/R-s0n/ars0n-framework-v2/issues/new/choose).
- **Security vulnerabilities:** Please report privately following [SECURITY.md](SECURITY.md) rather than opening a public issue.

## Frequently Asked Questions

**Q: Is this tool free and open source?**  
A: Yes. Ars0n Framework v2 is free and open-source software under **GPL-3.0** with no CLA. Some optional third-party recon integrations (SecurityTrails, Censys, Shodan) require your own API keys.

**Q: Can I run this on a cloud VPS instead of my laptop?**  
A: Yes. Use `docker-compose.prod.yml` with Caddy for automatic Let's Encrypt HTTPS, external `ARS0N_MASTER_KEY`, strong credentials, and authenticated remote MCP. See [docs/SELF_HOSTING.md](docs/SELF_HOSTING.md).

**Q: Why does building from source take longer than pulling GHCR images?**  
A: Building from source compiles 5 shared base images plus 57 service images locally one at a time for reliability, which takes 25-45 minutes on a cold cache. Using `docker-compose.ghcr.yml` pulls prebuilt multi-arch images (sharing deduplicated Chromium, Python, Alpine, and Debian base layers) in 2-5 minutes.

**Q: Do I need API keys to use the framework?**  
A: Many recon and active testing tools work out of the box without API keys. Adding API keys under **Settings -> API Keys** (encrypted at rest with AES-256-GCM) unlocks additional passive discovery sources.

**Q: Can I share one instance with teammates?**  
A: Yes. Admins can generate single-use invite links, assign roles (`admin` or `user`), and set per-target visibility (`private`, `team`, `shared`) with per-user ACL grants (`viewer`, `editor`, `owner`).

**Q: Is there a community or Discord server?**  
A: The community is the free forum at [rs0n.win](https://rs0n.win). There is no Discord server. For updates, follow [YouTube](https://www.youtube.com/@rs0n_live) (`@rs0n_live`), [LinkedIn](https://www.linkedin.com/company/ars0n-security/) (Ars0n Security), and [X](https://x.com/ars0nsecurity) (`@ars0nsecurity`).

**Q: Can I submit a pull request?**  
A: During Year 1 (Stage 0) of the v2.0 cycle, direct external PRs are paused while the solo maintainer stabilizes the v2.0 architecture. You can report bugs, propose tool updates, discuss ideas in GitHub Discussions, and freely maintain GPL-3.0 forks. See [CONTRIBUTING.md](CONTRIBUTING.md) and [GOVERNANCE.md](GOVERNANCE.md) for the Year 2 roadmap to community PRs.

**Q: Is it legal to use this tool?**  
A: Only test assets you own or have explicit written authorization to test (such as an active bug bounty program scope). Follow responsible disclosure practices for all findings.

## Ars0n Security Ecosystem

The framework is built by Harrison Richardson (`rs0n`) and [Ars0n Security](https://ars0nsecurity.com). It is free, self-hosted, and works on its own. This is what else we run:

| Site | What It Is |
| --- | --- |
| [Ars0n Security](https://ars0nsecurity.com) | Veteran-owned, AI-native security firm for small and medium businesses. Web, API, cloud, and AI red teaming, vulnerability triage, secure code review, threat modeling, MCP and AI supply chain security reviews, and managed secure software. Home of the [DREAM Initiative](https://ars0nsecurity.com/dream-initiative) for founders and transitioning veterans. |
| [rs0n.io](https://rs0n.io) | Free web security and attack surface scanners, SSRF and XSS payload references, and CVE dossiers with detection rules. Also a REST API and an MCP server with OAuth 2.1. [Private webhooks](https://rs0n.io/webhook) for out-of-band (OAST) testing need a paid plan. |
| [rs0n.xyz](https://rs0n.xyz) | Free six-session [bug bounty workshop](https://rs0n.xyz/workshop) that covers recon, manual testing, STRIDE threat modeling, and report writing, plus slides, notes, and resources. |
| [rs0n.win](https://rs0n.win) | Free community forum for bug bounty, AppSec, and security careers. |
| [rs0n.ai](https://rs0n.ai) | Cloud-hosted framework workflows for AI agents. Under construction. |

Follow along on [YouTube](https://www.youtube.com/@rs0n_live) (`@rs0n_live`), [LinkedIn](https://www.linkedin.com/company/ars0n-security/) (Ars0n Security), and [X](https://x.com/ars0nsecurity) (`@ars0nsecurity`).

## License

This project is licensed under the **GNU General Public License v3.0 (GPL-3.0)**. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for full details.

<p align="right">~ by rs0n w/ ❤️</p>
<p align="center"><em>Copyright (C) 2025-2027 Ars0n Security</em></p>
