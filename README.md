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
  <a href="#ars0n-security-ecosystem">Ecosystem</a> •
  <a href="#troubleshooting">Troubleshooting</a> •
  <a href="#frequently-asked-questions">FAQs</a> •
  <a href="https://www.youtube.com/@rs0n_live" target=”_blank”>YouTube</a> •
  <a href="https://www.linkedin.com/in/harrison-richardson-rs0n-7a55bb158/" target=”_blank”>LinkedIn</a>
</p>

<p align="center">
    <em>🚨 Beta 0.1.2 Out Now!! 🚨</em>
</p>

<div align="center"><img src="ai-native.png" alt="three pillars of the framework" width="600"></div>

<p align="center">If you haven't been keeping up with my progress on the tool, I just released a massive update that includes an MCP server that allows an AI Agent (or collection of agents) to do anything a user can through the UI.  I want to be super clear, though:  THIS TOOL IS NOT DESIGNED TO REPLACE MANUAL BUG BOUNTY HUNTING WITH AI!  Instead, my framework is designed to allow a human researcher to work seamlessly with both an AI system and a wide range of open-source tools, leveraging each for their specific advantages.</p>

<p align="center">I've spent a lot of time meeting/chatting with successful bug hunters over the last six months now that AI has become a central part of everyone's workflow.  The consistent thread I saw was that the most successful hunters had a deep understanding of the strengths and weaknesses of AI, automated tools, and humans.  Using this deep understanding, those successful researchers broke down their bug hunting methodology into thousands of individual steps and, based on what was needed, identified whether it's best solved by a human, AI, or automted tool.</p>

<p align="center">~ Human creativity will always be the key to success.  Humans have the unique ability to come up with ideas that have never been thought of before.  This is the "secret sauce", AI hunting hasn't changed that.  If you're doing the same thing everyone else is doing, you'll find the same bugs everyone else is finding.</p>

<p align="center">~ AI, specifically LLMs, excel in two areas: Converting unstructured data to structured data and building dynamic automated workflows that include complex decision-making.  The framework's MCP server includes 150+ tools to facilitate that process, as well as an "Education Layer" that provides your AI system with the knowledge of an experienced hunter.</p>

<p align="center">~ And finally, when you have a repetitive task that needs to be done fast, we pass those over to one of 50+ battle tested open-source scanning tools.</p>

<p align="center">This combination is what successful bug bounty hunters are doing today.  My goal is to make a clear path for beginners to start hunting in the same way, as soon as possible!</p>

<p align="center">My full bug bounty hunting methodology built into a single framework!  Automate the most common bug bounty hunting workflows and <em>Earn While You Learn</em>!</p>

<div align="center">
  <em><b>Watch This Video First&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;Watch This Video Second</em><b>
</div>

<div align="center">
  <a href="https://www.youtube.com/watch?v=Kw1tPiVxBTg">
    <img src="journey.png" width="250px" alt="Youtube Thumbnail" style="border-radius: 12px;">
  </a>&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
  <a href="https://www.youtube.com/watch?v=4UcyfLk5TYw">
    <img src="update.png" width="250px" alt="Youtube Thumbnail" style="border-radius: 12px;">
  </a>
</div><br>

<p align="center">The goal of this tool is to eliminate the barrier of entry for bug bounty hunting.  My hope is that someone can pick up this tool and start hunting on day one of their AppSec journey 🚀</p>

<h4 align="center">
🤠 Did you know that over 95% of scientists believe there is a direct correlation between the amount of coffee I drink and how quickly I can build new features?  Crazy, right?!  Well, now you can test their hypothesis and Buy Me a Coffee through this fancy button!!  🤯
<br>
<br>
<a href="https://www.buymeacoffee.com/rs0n.evolv3" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/default-orange.png" alt="Buy Me A Coffee" height="41" width="174"></a>
</h4>

## About

Howdy!  My name is Harrison Richardson, or `rs0n` (arson) when I want to feel cooler than I really am.  The code in this repository started as a small collection of scripts to help automate many of the common Bug Bounty hunting processes I found myself repeating.  Over time, I built these scripts into an open-source framework that helped thousands of people around the world begin their bug bounty hunting journey.  

However, the first implementation of the framework had a wide range of issues.  The majority of the problems were a result of the tool never being designed with the intent of being shared as an open-source project.  So I got to work on a version 2 that would solve these problems and bring my vision to life!

<img src="full.png" alt="screenshot of framework" align="center">

**The Ars0n Framework V2** is designed to be a tool that allows people to start REAL bug bounty hunting against actual targets on day one!  The framework acts as a wrapper around 50+ widely used bug bounty hunting tools and a clever UI design forces the user into a correct hunting methodology.  It is literally impossible to use this tool without going through rs0n's process!  

The results of each tool are stored in a central database and can be used for understanding/visualizing the target company's attack surface.  Each section also includes a "Help Me Learn!" dropdown that includes a lession plan to help the user understand what part of the methodology they are at, what they are trying to acheive, and most importantly the "Why?" behind it.

My hope is that this modular framework will act as a canvas to help share what I've learned over my career to the next generation of Security Engineers!  Trust me, we need all the help we can get!!

<p align="center"><b>Pre-Alpha Demo Videos</b></p>

<div align="center">
  <a href="https://www.youtube.com/watch?v=u-yPpd0UH8w">
    <img src="thumbnail.png" width="250px" alt="Youtube Thumbnail" style="border-radius: 12px;">
  </a>&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
  <a href="https://www.youtube.com/watch?v=kAO0stO-hBg">
    <img src="thumbnail2.png" width="250px" alt="Youtube Thumbnail" style="border-radius: 12px;">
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
    <a href="https://github.com/digininja/CeWL">CeWL</a> - Custom word list generator that spiders websites to create targeted wordlists<br>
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
    <a href="https://github.com/trufflesecurity/trufflehog">TruffleHog</a> - Finds and verifies leaked secrets across code, git history and files<br>
    <a href="https://github.com/hannob/snallygaster">Snallygaster</a> - Scans for sensitive files accidentally exposed on web servers<br>
    <a href="https://github.com/arthaud/git-dumper">git-dumper</a> - Reconstructs a source tree from an exposed .git directory<br>
    <a href="https://github.com/internetwache/GitTools">GitTools</a> - Finds, dumps and extracts exposed .git repositories<br>
    <a href="https://github.com/s0md3v/Arjun">Arjun</a> - Discovers hidden HTTP parameters in the query, body and headers<br>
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
    <a href="https://github.com/0xacb/recollapse">REcollapse</a> - Input-normalization fuzzer for SSRF, open-redirect and bypass primitives<br>
    <a href="https://github.com/sAjibuu/Upload_Bypass">Upload_Bypass</a> - File-upload restriction bypass testing<br>
    <a href="https://github.com/edoardottt/pphack">pphack</a> - Client-side prototype pollution scanner<br>
    <a href="https://github.com/ticarpi/jwt_tool">jwt_tool</a> - JWT analysis, tampering and attack toolkit<br>
    <a href="https://github.com/devploit/nomore403">nomore403</a> - Bypasses 401/403 responses with header, path and method tricks<br>
    <a href="https://github.com/ivan-sincek/forbidden">forbidden</a> - Access-control bypass tester for forbidden endpoints<br>
    <a href="https://github.com/Hackmanit/Web-Cache-Vulnerability-Scanner">Web Cache Vulnerability Scanner</a> - Detects web cache poisoning and deception<br>
    <a href="https://github.com/omranisecurity/CacheBoom">CacheBoom</a> - Web cache poisoning discovery and verification<br>
    <a href="https://github.com/hahwul/smugglex">smugglex</a> - HTTP request smuggling detection<br>
    <a href="https://github.com/neex/http2smugl">http2smugl</a> - HTTP/2 request smuggling detection<br>
    <a href="https://github.com/dolevf/graphw00f">graphw00f</a> - Fingerprints the GraphQL engine behind an endpoint<br>
    <a href="https://github.com/dolevf/graphql-cop">graphql-cop</a> - Audits GraphQL endpoints for common misconfigurations<br>
    <a href="https://github.com/nikitastupin/clairvoyance">Clairvoyance</a> - Recovers a GraphQL schema when introspection is disabled<br>
</p>

## Download And Install

This framework consists of 50+ Docker containers along w/ a Docker Compose Manifest to automate the process of deploying these containers.

1. Download the Zip File for the <a href="https://github.com/R-s0n/ars0n-framework-v2/releases/download/beta-0.1.2/ars0n-framework-v2-beta-0.1.2.zip">latest release</a>
2. Unzip the files
3. Navigate to the directory with the `docker-compose.yml` file
4. Build and start it with `.\build.ps1` (Windows) or `./build.sh` (Mac/Linux) - a sequential build that avoids the parallel-build races on Docker's containerd image store (see the OS-specific steps below)
5. Access the framework at `http://localhost` (or `http://<server-ip>` from other machines)

*HINT: If you get a docker error, the problem is probably w/ docker, not my framework*

### Windows

**Step 1:** Download the framework
```powershell
Invoke-WebRequest -Uri "https://github.com/R-s0n/ars0n-framework-v2/releases/download/beta-0.1.2/ars0n-framework-v2-beta-0.1.2.zip" -OutFile "ars0n-framework-v2-beta-0.1.2.zip"
```

**Step 2:** Extract the zip file
```powershell
Expand-Archive -Path "ars0n-framework-v2-beta-0.1.2.zip" -DestinationPath "."
```

**Step 3:** Navigate to the framework directory
```powershell
cd ars0n-framework-v2
```

**Step 4:** Build and start the framework
```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
```
> This builds the tool images **one at a time**, then starts the stack. **Build with the script — do not run `docker compose up -d --build`.** That parallel build compiles all ~57 services at once, and on Docker Desktop 29's containerd image store two builds exporting at the same time race and fail with `image "...": already exists` or `failed to prepare extraction snapshot ... parent snapshot does not exist`; heavy parallel compiles can also trip a BuildKit `context deadline exceeded`. These are **concurrency races, not a resource shortage — a more powerful machine does not avoid them**, and no Compose setting throttles the parallel build on Docker 29 (`COMPOSE_PARALLEL_LIMIT` bounds container start/pull, not builds). The script builds serially instead, and it retries transient failures and clears a corrupted build cache automatically. Cached images make re-runs fast.

**Step 5:** Access the framework at `http://localhost`

### Mac

**Step 1:** Download the framework
```bash
curl -L -o ars0n-framework-v2-beta-0.1.2.zip "https://github.com/R-s0n/ars0n-framework-v2/releases/download/beta-0.1.2/ars0n-framework-v2-beta-0.1.2.zip"
```

**Step 2:** Extract the zip file
```bash
unzip ars0n-framework-v2-beta-0.1.2.zip
```

**Step 3:** Navigate to the framework directory
```bash
cd ars0n-framework-v2
```

**Step 4:** Build and start the framework
```bash
chmod +x build.sh && ./build.sh
```
> This builds the tool images **one at a time**, then starts the stack. **Build with the script — do not run `docker compose up -d --build`.** That parallel build compiles all ~57 services at once, and Docker's containerd image store (default since Docker 29) races when two builds export at the same time (`image "...": already exists` or `failed to prepare extraction snapshot ... parent snapshot does not exist`); heavy parallel compiles can also trip a BuildKit `context deadline exceeded`. These are **concurrency races, not a resource shortage — a more powerful machine does not avoid them**, and no Compose setting throttles the parallel build on Docker 29 (`COMPOSE_PARALLEL_LIMIT` bounds container start/pull, not builds). The script builds serially instead, and it retries transient failures and clears a corrupted build cache automatically. Cached images make re-runs fast.

**Step 5:** Access the framework at `http://localhost`

### Linux

**Step 1:** Download the framework
```bash
wget "https://github.com/R-s0n/ars0n-framework-v2/releases/download/beta-0.1.2/ars0n-framework-v2-beta-0.1.2.zip"
```

**Step 2:** Extract the zip file
```bash
unzip ars0n-framework-v2-beta-0.1.2.zip
```

**Step 3:** Navigate to the framework directory
```bash
cd ars0n-framework-v2
```

**Step 4:** Build and start the framework
```bash
chmod +x build.sh && ./build.sh
```
> This builds the tool images **one at a time**, then starts the stack. **Build with the script — do not run `docker compose up -d --build`.** That parallel build compiles all ~57 services at once, and Docker's containerd image store (default since Docker 29) races when two builds export at the same time (`image "...": already exists` or `failed to prepare extraction snapshot ... parent snapshot does not exist`); heavy parallel compiles can also trip a BuildKit `context deadline exceeded`. These are **concurrency races, not a resource shortage — a more powerful machine does not avoid them**, and no Compose setting throttles the parallel build on Docker 29 (`COMPOSE_PARALLEL_LIMIT` bounds container start/pull, not builds). The script builds serially instead, and it retries transient failures and clears a corrupted build cache automatically. Cached images make re-runs fast.

**Step 5:** Access the framework at `http://localhost`

## Updating

The framework includes update scripts that will bring you to the latest version from **any** previous version.  Your scan data, API keys, and settings are stored in Docker volumes and will be preserved automatically.

### Windows

```powershell
powershell -ExecutionPolicy Bypass -File update.ps1
```

### Mac / Linux

```bash
chmod +x update.sh
./update.sh
```

### What the update does

1. Stops the running containers (your data in Docker volumes is safe)
2. Backs up your `docker-compose.yml` and `wordlists` in case you customized them
3. Pulls the latest release code via git
4. Rebuilds all containers with the new code
5. Starts the framework - the database schema is automatically migrated on startup

> **Note:** If you downloaded the framework as a zip file, the update script will initialize a git repository for you automatically.  Future updates will be faster since git only downloads what changed.

## Getting Started

Once you have the Ars0n Framework v2 running, you'll be presented with a welcome screen that offers several options to begin your bug bounty hunting journey. Here's how to get started:

### Option 1: Create a New Scope Target

**Best for:** Starting fresh reconnaissance on a new target

1. **Choose Target Type:**
   - **Company**: Any asset owned by an organization (e.g., "Google")
   - **Wildcard**: Any subdomain under the root domain (e.g., "*.google.com")
   - **URL**: Specific attack vector targeting a single domain (e.g., "https://hackme.google.com")

2. **Enter Target Information:**
   - For Company targets: Enter the company name
   - For Wildcard targets: Enter the wildcard domain pattern
   - For URL targets: Enter the specific URL

3. **Begin Reconnaissance:**
   - The framework will automatically start gathering intelligence about your target
   - You can then run individual tools or use the Auto Scan feature

### Option 2: Import Existing Scan Data

**Best for:** Learning from pre-scanned data or resuming previous sessions

#### Import from File:
1. Download a `.rs0n` file (like those available in the [scan data repository](https://github.com/R-s0n/ars0n-framework-v2-scan-data))
2. Click "Import Scan Data" in the welcome screen
3. Select "Upload File" and choose your `.rs0n` file
4. The framework will import all scope targets and associated scan results

#### Import from URL:
1. Click "Import Scan Data" in the welcome screen
2. Select "Import from URL"
3. Enter the raw GitHub URL of a `.rs0n` file:
   ```
   https://github.com/R-s0n/ars0n-framework-v2-scan-data/raw/refs/heads/main/Grammarly/rs0n-export-2025-07-27T18-19-17.rs0n
   ```
4. The framework will download and import the data automatically

### Option 3: Use Pre-Scanned Data for Learning

**Best for:** Understanding the bug bounty hunting process without running scans

The [Ars0n Framework v2 Scan Data Repository](https://github.com/R-s0n/ars0n-framework-v2-scan-data) contains real-world scan data that you can import to learn:

- **Subdomain Discovery**: How various tools find subdomains and assets
- **Vulnerability Assessment**: Common security issues and how they're identified
- **Attack Surface Mapping**: Understanding an organization's digital footprint
- **Reconnaissance Methodology**: The systematic approach to bug bounty hunting

## Workflows

The Ars0n Framework v2 supports three distinct workflows, each designed for different reconnaissance scenarios and objectives. Each workflow follows rs0n's proven bug bounty methodology and automatically guides users through the correct sequence of tools and techniques.

### Company Workflow

**Objective:** Discover and map all digital assets owned by an organization to build a comprehensive attack surface for security testing.

The Company workflow is designed to answer the question: "What does this organization's entire digital footprint look like?" This workflow takes a company name and systematically discovers all assets that organization owns or operates, both on-premises and in the cloud.

#### Key Steps:

1. **ASN (On-Prem) Network Ranges** - Discover network infrastructure owned by the organization
   - **Tools:** Amass Intel, Metabigor
   - **Purpose:** Intelligence gathering and ASN enumeration for comprehensive network range discovery
   - **How:** Uses company name to discover Autonomous System Numbers (ASNs) and associated IP network ranges through WHOIS data and BGP routing information

2. **Discover Live Web Servers (On-Prem)** - Find active web services in discovered network ranges
   - **Tools:** IP/Port scanning and Live Web Server detection
   - **Purpose:** Process discovered network ranges to identify live IP addresses and active web servers
   - **How:** Port scans network ranges and validates HTTP/HTTPS services within the organization's infrastructure

3. **Root Domain Discovery (No API Key)** - Find company domains using free/public sources
   - **Tools:** Google Dorking, CRT (Certificate Transparency), Reverse Whois
   - **Purpose:** Discover company domains and subdomains using publicly available information
   - **How:** Advanced Google search techniques, certificate transparency logs analysis, and reverse WHOIS lookups to find domains registered by the same entity

4. **Root Domain Discovery (API Key)** - Enhanced domain discovery using premium services
   - **Tools:** SecurityTrails, GitHub Recon Tools, Shodan CLI/API, Censys
   - **Purpose:** Comprehensive domain discovery using commercial APIs and databases
   - **How:** Leverages premium DNS/domain data providers, searches GitHub repositories for organization mentions, and queries internet scanning databases

5. **Consolidate Root Domains** - Organize discovered domains for systematic enumeration
   - **Tools:** Domain consolidation engine
   - **Purpose:** Create a unified list of unique root domains and prepare for subdomain enumeration
   - **How:** Deduplicates discovered domains and automatically creates Wildcard targets for comprehensive subdomain discovery

6. **Cloud Asset Enumeration (DNS)** - Discover cloud-hosted assets and services
   - **Tools:** Amass Enum, DNSx
   - **Purpose:** Advanced DNS enumeration and cloud asset discovery across all discovered domains
   - **How:** DNS brute-forcing, certificate transparency analysis, and comprehensive DNS record discovery to find cloud-hosted assets and subdomains

**Result:** Complete visibility into the company's attack surface, enabling security teams to explore all discovered targets and conduct comprehensive Nuclei scanning against live assets.

### Wildcard Workflow  

**Objective:** Comprehensively enumerate all subdomains under a root domain and prioritize the most valuable targets for manual testing.

The Wildcard workflow solves a critical problem faced by bug bounty hunters: after discovering hundreds or thousands of subdomains, how do you know which ones are worth your limited time? This workflow not only finds subdomains but intelligently ranks them based on their likelihood of containing vulnerabilities.

#### Key Steps:

1. **Amass Enum** - Advanced subdomain enumeration and OSINT reconnaissance
   - **Tools:** Amass Enum
   - **Purpose:** Powerful subdomain enumeration and OSINT tool for in-depth reconnaissance
   - **How:** Uses active and passive techniques including DNS brute-forcing, certificate transparency, and multiple data sources for comprehensive subdomain discovery

2. **Subdomain Scraping** - Gather subdomains from multiple OSINT sources
   - **Tools:** Sublist3r, Assetfinder, GAU, CTL, Subfinder
   - **Purpose:** Comprehensive subdomain discovery using various OSINT techniques and data sources
   - **How:** Queries search engines, certificate databases, web archives (Wayback Machine, Common Crawl), and multiple subdomain databases

3. **Consolidate Subdomains & Discover Live Web Servers - Round 1** - First consolidation and validation
   - **Tools:** Consolidation engine, Live Web Server detection
   - **Purpose:** Remove duplicates and identify which subdomains are serving live content
   - **How:** Deduplicates discovered subdomains and probes for HTTP/HTTPS responses to find active web servers

4. **Brute-Force** - Advanced DNS resolution and custom wordlist generation
   - **Tools:** ShuffleDNS, CeWL
   - **Purpose:** DNS brute-forcing with custom wordlists and mass DNS resolution
   - **How:** Generates target-specific wordlists from discovered content and performs high-speed DNS brute-forcing to find additional subdomains

5. **Consolidate Subdomains & Discover Live Web Servers - Round 2** - Second consolidation round
   - **Tools:** Consolidation engine, Live Web Server detection
   - **Purpose:** Process new brute-force discoveries and validate accessibility
   - **How:** Incorporates newly discovered subdomains and confirms they're serving live content

6. **JavaScript/Link Discovery** - Deep web application analysis
   - **Tools:** GoSpider, Subdomainizer
   - **Purpose:** Web scraping and crawling to discover hidden endpoints and JavaScript-embedded subdomains
   - **How:** Crawls live web applications and analyzes JavaScript files for embedded URLs, API endpoints, and additional subdomains

7. **Consolidate Subdomains & Discover Live Web Servers - Round 3** - Final consolidation
   - **Tools:** Consolidation engine, Live Web Server detection
   - **Purpose:** Final validation of all discovered assets from JavaScript/link analysis
   - **How:** Processes all newly discovered subdomains and ensures comprehensive live web server identification

8. **Decision Point - ROI Analysis** - Prioritize targets for manual testing
   - **Tools:** Screenshot capture, Metadata analysis
   - **Purpose:** Gather intelligence to identify targets with the greatest ROI for bug bounty hunting
   - **How:** Takes screenshots of web applications and analyzes metadata to identify signs of vulnerabilities, lack of maintenance, or large attack surfaces

**Key Value - MetaData Results:** The MetaData step provides detailed intelligence about each discovered URL, including:
- **Technologies Used:** Frameworks, CMS platforms, server software, and third-party services
- **Security Headers:** Analysis of security-related HTTP headers and their configurations
- **SSL/TLS Information:** Certificate details, encryption settings, and potential vulnerabilities  
- **DNS Records:** Complete DNS record analysis for each subdomain
- **HTTP Response Analysis:** Status codes, content types, and response characteristics
- **Architecture Insights:** Server configurations and application stack information

**Key Value - ROI Scoring Algorithm:** Based on rs0n's years of bug bounty hunting experience, each target receives an ROI (Return on Investment) score that predicts how likely it is to contain vulnerabilities. The algorithm considers:

- **SSL/TLS Issues:** Expired, self-signed, or misconfigured certificates (+25 points each)
- **Content Richness:** Number of discovered endpoints and functionality (+1-3 points per endpoint)
- **Technology Stack:** Presence of specific technologies known to have vulnerabilities (+3 points per technology)
- **Security Misconfigurations:** Missing security headers like CSP (+10 points)
- **Application Complexity:** Caching headers and dynamic content indicators (+10 points)
- **Error Pages:** 404 responses that might reveal information (+50 points)

This ROI scoring system directly addresses the biggest challenge beginners face in bug bounty hunting: **knowing where to start testing after subdomain enumeration**. Instead of randomly testing hundreds of targets, hunters can focus their efforts on the highest-scoring assets that are most likely to yield results.

### URL Workflow

**Objective:** Educational workflow that teaches manual bug bounty hunting techniques through dynamic, personalized lesson plans built specifically for your target.

The URL workflow represents the core educational mission of the Ars0n Framework v2: **helping aspiring bug bounty hunters earn money while they learn**. This workflow takes a specific target URL and builds customized, hands-on lessons that teach real-world manual testing techniques using that actual target.

**Educational Philosophy:** While skilled bug bounty hunters can use this tool headless with complex scripts, the primary goal is education. The URL workflow bridges the gap between theoretical knowledge and practical application by providing guided, hands-on learning experiences with real targets.

**Status:** Currently under development. This represents the most ambitious educational component of the framework.

**Planned Educational Modules:**

1. **Client-Side Injection Testing**
   - **Discovery:** Automatically identifies locations where user input is reflected in the DOM
   - **Classification:** Guides users through determining if reflection is stored or reflected
   - **Manual Testing:** Step-by-step walkthrough of testing various XSS payloads
   - **Automation:** Provides automated tools to validate findings and complete the learning process

2. **Server-Side Vulnerability Assessment**
   - **SQL Injection:** Interactive lessons on identifying and exploiting database vulnerabilities
   - **Command Injection:** Hands-on training for OS command injection discovery and exploitation
   - **File Upload Vulnerabilities:** Guided exercises in bypass techniques and payload crafting

3. **Authentication and Authorization**
   - **Session Management:** Dynamic lessons on session token analysis and manipulation
   - **Access Control:** Interactive training on privilege escalation and authorization bypass
   - **Multi-Factor Authentication:** Hands-on exercises in MFA bypass techniques

4. **Business Logic Vulnerabilities**
   - **Workflow Manipulation:** Target-specific lessons on business process exploitation
   - **Parameter Tampering:** Interactive exercises in logical flaw discovery
   - **Race Conditions:** Hands-on training for timing-based vulnerabilities

5. **Advanced Techniques**
   - **CSRF and SSRF:** Personalized lessons based on target architecture
   - **XXE and Deserialization:** Target-specific payload development and testing
   - **API Security:** Interactive lessons on REST/GraphQL vulnerability discovery

**Learning Methodology:**
Each module follows the proven "Discover → Understand → Test → Validate" approach:
- **Discover:** Automated tools find potential vulnerability locations
- **Understand:** Educational content explains the vulnerability class and impact
- **Test:** Guided manual testing with target-specific examples and payloads
- **Validate:** Automated verification tools confirm findings and reinforce learning

**Real-World Application:** By using actual targets instead of synthetic labs, students learn to navigate real-world challenges like WAFs, rate limiting, and complex application logic - preparing them for successful bug bounty hunting careers.

**Current Alternative:** While the URL workflow is in development, students can use the Wildcard workflow to discover targets, then apply manual testing techniques learned through external resources.

## MCP Server (AI Assistant Integration)

The framework ships with a **Model Context Protocol (MCP) server** that exposes its data and scan controls to AI assistants (Claude Desktop, Claude Code, Cursor, and other MCP-capable clients). With it connected, you can ask an assistant to run recon workflows, query discovered subdomains/URLs/findings, and triage attack surface in natural language.

### What it exposes

The server registers **159 tools** across thirteen categories:

- **Scope and targets** (9): list, add, activate and delete scope targets, update ROI scores, manage scope rules, read scope overview and per-target statistics
- **Scan execution and workflows** (12): run any individual tool (amass, subfinder, httpx, nuclei, katana, ffuf, arjun, etc.), check or cancel a running scan, read overall per-target scan status, read raw tool output, run the full Company / Wildcard / URL workflows or individual phases, drive auto-scan sessions
- **Recon data queries** (21): subdomains, company domains, network ranges, live servers, target URLs, endpoints, parameters, DNS records, discovered IPs, technologies, cloud assets, Nuclei findings and the consolidated attack surface
- **Bug bounty analysis** (13): subdomain-takeover candidates, exposed panels, API endpoints, sensitive files, interesting responses, unique hosts, queries by CIDR or tech stack, cross-target search and scan diffing
- **Endpoints and attack surface** (12): consolidate discovered endpoints, run endpoint validation and investigation scans, read their results, manage attack vectors, capture and manage a manual crawl, manage client identifiers
- **Request flow replay** (8): the repeater - search the capture corpus, edit raw HTTP bytes and send them at the live target, with a full version history that never overwrites the original; the flows reconstructed from captured traffic, read as a graph and re-run end to end; active flow detection with a dry run that sends nothing; the per-target engagement config (mandatory header, rate cap, timeout) and which endpoints detection may reach; and the builder for multi-step flows with values carried between steps and conditions that branch on the response
- **Vulnerability scanning** (15): the per-vector scanners behind the URL workflow, covering XSS, SQL injection, command injection and SSTI, LFI, web cache, request smuggling, SSRF and open redirect, GraphQL, sensitive data leaks, access bypass, exposed git, fuzzing and hidden-parameter enumeration
- **Authentication and authorization** (23): document and replay register/login/MFA/reset flows step by step, manage auth recordings and session tokens, check token validity, and manage identity patterns plus role, policy and discretionary access models
- **Target behaviour probe** (9): configure, dry run and execute the WAF and rate-limit probe, list its targets and read run status and results
- **Threat model and notes** (3): create, read, update and delete STRIDE threat model entries and their notes
- **Methodology and guidance** (12): the built-in methodology, "what should I do next" guidance (which now names the agent role that should clear each blocker or gap), the attack vector model and per-tool guidance, the vendored bug-bounty knowledge base (browse/read/search), the per-class attack playbook, the session-refresh playbook, the XSS/SQLi workflow runbooks, and the per-target engagement goal gate that holds hunting until a PoC-backed objective is set
- **Agent roles and context budget** (2): `manage_agent_roles` browses a methodology-anchored catalogue of hunt roles (recon, mapping, scanning, bypass, analysis, support) and assumes one for the session - each role carries a mandate, advisory tool boundaries, entry/exit criteria, a measured definition of done, and handoffs to the next role (a one-line hint for the role that owns the current methodology step also rides every tool result); `manage_context` reports a per-session context budget (server-output characters by tier, topic and tool, a floor estimate that never gates) and records a hunting-strategy change that drops disposable STRATEGY-tier lessons when `CONTEXT_STRATEGY_GATE=on`. Tool scoping is advisory only: the client still sees every tool, and the one hard gate remains the operator goal gate
- **Settings and configuration** (20): read all settings and modify rate limits, custom HTTP (user-agent/header), Burp Suite config, recon API keys and AI provider API keys (`get_settings`, `update_settings`, `set_api_key`/`delete_api_key`, `set_ai_api_key`/`delete_ai_api_key`), plus tool configs, wordlists, database bundles, HackerOne scope import, screenshots and scan exports. The MCP Server section itself is read-only via MCP.

The count is not hardcoded: `/health` reports the number of tools actually registered at startup, so it cannot drift from the code.

### Connecting

The MCP server **starts automatically** with the stack and listens on **port 3001** using the SSE transport. `docker-compose.yml` publishes it on `127.0.0.1` only (see [Authentication and remote access](#authentication-and-remote-access)):

- SSE endpoint: `http://localhost:3001/sse`
- Health check: `http://localhost:3001/health` → `{"status":"ok","version":"2.1.0","tools":159}`

Verify it's up:
```bash
curl http://localhost:3001/health
```

Most clients that support **remote SSE MCP servers** can point directly at the SSE endpoint. For stdio-only clients (e.g. Claude Desktop), bridge to it with [`mcp-remote`](https://www.npmjs.com/package/mcp-remote):

```json
{
  "mcpServers": {
    "ars0n-framework": {
      "command": "npx",
      "args": ["-y", "--before=2026-10-15T00:00:00Z", "mcp-remote@0.1.38", "http://localhost:3001/sse"]
    }
  }
}
```

`npx` runs `mcp-remote` on your host, outside Docker, so keep both pins: `mcp-remote@0.1.38` is the vetted version, and `--before` stops npm from resolving its dependencies to releases newer than the vetted date. See [scripts/supply-chain](scripts/supply-chain/README.md). If your `~/.npmrc` sets `min-release-age`, run that command with `--userconfig` pointing at an empty file (add `"--userconfig=/path/to/empty-npmrc"` to `args`), because npm 11.10+ rejects `min-release-age` together with `--before`.

Claude Code (CLI):
```bash
claude mcp add --transport sse ars0n-framework http://localhost:3001/sse
```

### Authentication and remote access

By default the MCP server is **unauthenticated** - anyone who can reach port 3001 can run scans and delete targets, which is why `docker-compose.yml` publishes it as `"127.0.0.1:3001:3001"`. To require a token, set `MCP_AUTH_TOKEN` in the `mcp-server` service environment in `docker-compose.yml`:

```yaml
  mcp-server:
    environment:
      DATABASE_URL: postgres://postgres:postgres@db:5432/ars0n
      MCP_PORT: "3001"
      API_URL: http://api:8443
      MCP_AUTH_TOKEN: "your-secret-token"   # add this
```

Then supply the token from the client as `Authorization: Bearer your-secret-token` or as a `?token=your-secret-token` query parameter on the SSE URL (e.g. `http://localhost:3001/sse?token=your-secret-token`). The startup logs print a warning whenever no token is set.

| Variable | Default | What it does |
|---|---|---|
| `MCP_AUTH_TOKEN` | unset (no auth) | When set, `/sse` and `/messages` need `Authorization: Bearer <token>` or `?token=<token>`. `/health` needs no token. |
| `MCP_ALLOWED_HOSTS` | `localhost,127.0.0.1,[::1],mcp-server` | Comma-separated host names the `Host` header may carry (any port). It is the DNS-rebinding guard: any other name gets `403`, on every route. |
| `MCP_MAX_TOOL_INPUT_ELEMENTS` | `10000` | Cap on array elements plus object keys in one tool call, so a huge argument cannot run the server out of memory. Pass big wordlists in the `content` string instead. |

**Using it from another machine.** The simplest way needs no config change: an SSH tunnel, then use `http://localhost:3001/sse` as usual:
```bash
ssh -N -L 3001:127.0.0.1:3001 user@server
```

To expose it directly instead, do all three:
1. Set a long random `MCP_AUTH_TOKEN` (e.g. `openssl rand -hex 32`).
2. Publish it on one explicit interface, `"<server-ip>:3001:3001"`, never a bare `"3001:3001"`.
3. Add that IP or hostname to `MCP_ALLOWED_HOSTS`, keeping the defaults (e.g. `localhost,127.0.0.1,[::1],mcp-server,192.168.1.100`).

The token travels in cleartext over plain HTTP, so only do this on a trusted network or behind TLS, and prefer the header over `?token=`, which ends up in logs.

## Remote Access

The Ars0n Framework v2 supports remote access from any machine on your network using an nginx reverse proxy architecture.

> **Security:** the UI and API have no login, and the API controls the host's Docker. `docker-compose.yml` publishes port 80 on all interfaces so LAN access works. On a VPS or any untrusted network, change it to `"127.0.0.1:80:80"` and use an SSH tunnel (`ssh -N -L 8080:127.0.0.1:80 user@server`, then browse `http://localhost:8080`), or restrict port 80 with your cloud provider's firewall. Host firewalls such as `ufw` do **not** filter Docker-published ports ([Docker docs](https://docs.docker.com/engine/network/packet-filtering-firewalls/)).

### Accessing the Framework

**From the same machine:**
```
http://localhost
```

**From another machine on your network:**
```
http://<server-ip>
```

### Finding Your Server IP

**Windows:**
```powershell
ipconfig
```
Look for "IPv4 Address" (e.g., 192.168.1.100)

**Linux/Mac:**
```bash
hostname -I
```

### Firewall Configuration (if needed)

If you need to access the framework from other machines, ensure port 80 is open on your server:

**Windows (PowerShell as Administrator):**
```powershell
New-NetFirewallRule -DisplayName "Ars0n Framework" -Direction Inbound -Protocol TCP -LocalPort 80 -Action Allow
```

**Linux (Ubuntu/Debian):**
```bash
sudo ufw allow 80/tcp
```

**Linux (CentOS/RHEL):**
```bash
sudo firewall-cmd --permanent --add-port=80/tcp
sudo firewall-cmd --reload
```

### How It Works

The framework uses nginx as a reverse proxy to provide a single entry point:

```
Browser → http://server-ip:80 → nginx
                                  ├─→ /api/* → Backend API
                                  └─→ /* → React Frontend
```

All services communicate internally via Docker networking. Only port 80 needs to be exposed for full functionality.

### Custom Port

To use a different port (e.g., 8080), edit `docker-compose.yml`:

```yaml
nginx:
  ports:
    - "8080:80"
```

Then access at `http://<server-ip>:8080`

## Troubleshooting

This section covers common issues you may encounter when setting up and running the Ars0n Framework v2. Most problems are related to Docker configuration or system requirements.

### Docker Not Installed

**Error:** `docker: command not found`, `docker-compose: command not found` or `docker: 'compose' is not a docker command`

**Solution:**
- **Windows:** Download and install [Docker Desktop for Windows](https://docs.docker.com/desktop/install/windows-install/)
- **Mac:** Download and install [Docker Desktop for Mac](https://docs.docker.com/desktop/install/mac-install/)
- **Linux (Ubuntu/Debian):** install Docker Engine and the Compose v2 plugin from Docker's apt repository. Set the repository up first by following [Ubuntu](https://docs.docker.com/engine/install/ubuntu/) or [Debian](https://docs.docker.com/engine/install/debian/). The old `docker-compose` (v1) package is end-of-life and cannot run the build scripts, which call `docker compose`.
  ```bash
  sudo apt update
  sudo apt install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
  docker compose version
  sudo systemctl start docker
  sudo systemctl enable docker
  sudo usermod -aG docker $USER
  ```

### Verify Docker Installation

Before running the Ars0n Framework, test your Docker installation with these simple examples:

**Test Docker:**
```bash
docker run hello-world
```

You should see output like:
```
Hello from Docker!
This message shows that your installation appears to be working correctly.
```

**Test Docker Compose:**

Create a file named `test-docker-compose.yml`:
```yaml
services:
  hello-world:
    image: hello-world
    container_name: test-hello-world
```

Then run:
```bash
docker compose -f test-docker-compose.yml up
```

You should see the same hello-world message. If both tests pass, your Docker installation is working correctly and you can proceed with the Ars0n Framework.

### Docker Service Not Running

**Error:** `Cannot connect to the Docker daemon` or `docker daemon is not running`

**Solution:**
- **Windows:** Start Docker Desktop application
- **Mac:** Start Docker Desktop application
- **Linux:**
  ```bash
  sudo systemctl start docker
  sudo systemctl status docker
  ```

### Permission Denied Errors

**Error:** `permission denied while trying to connect to the Docker daemon socket`

**Solution:**
- **Linux:** Add your user to the docker group and restart your session:
  ```bash
  sudo usermod -aG docker $USER
  newgrp docker
  ```
- **Windows/Mac:** Ensure Docker Desktop is running with appropriate permissions

### Port Conflicts

**Error:** `port is already allocated` or `bind: address already in use`

**Solution:**
- Check if port 80 is already in use:
  ```bash
  # Linux/Mac
  sudo netstat -tulpn | grep :80
  
  # Windows
  netstat -ano | findstr :80
  ```
- Stop conflicting services or modify the docker-compose.yml to use a different port (e.g., change `"80:80"` to `"8080:80"` in the nginx service)

### Insufficient Resources

**Error:** `no space left on device` or `memory allocation failed`

**Solution:**
- **Windows/Mac:** Increase Docker Desktop memory allocation (8GB+ recommended)
- **Linux:** Check available disk space and memory:
  ```bash
  df -h
  free -h
  ```
- Clean up Docker resources:
  ```bash
  docker system prune -a
  docker volume prune
  ```

### Corporate/Enterprise Docker Restrictions

**Error:** `authentication required` or `registry access denied`

**Solution:**
- Configure Docker to use your organization's registry:
  ```bash
  docker login your-company-registry.com
  ```
- Update docker-compose.yml to use authenticated image sources
- Contact your IT department for Docker Enterprise configuration

### Docker-in-Docker (DinD) Issues

**Error:** `Cannot connect to the Docker daemon` when running inside containers

**Solution:**
- Ensure Docker socket is properly mounted in docker-compose.yml
- For enterprise environments, configure Docker BuildKit:
  ```bash
  export DOCKER_BUILDKIT=1
  ./build.sh        # Windows: .\build.ps1  — always build via the script, not `docker compose up --build`
  ```

### Database Connection Issues

**Error:** `connection refused` or `database is starting up`

**Solution:**
- Wait for the database to fully initialize (health check may take 30+ seconds)
- Check database container logs:
  ```bash
  docker logs ars0n-framework-v2-db-1
  ```
- Restart the database service:
  ```bash
  docker compose restart db
  ```

### Container Build Failures

**Error:** `failed to build` or `build context`

**Solution:**
- Ensure all required files are present in the project directory
- `toomanyrequests` or HTTP 429 from Docker Hub means anonymous pulls are rate-limited: run `docker login` and re-run the build script
- Check Dockerfile syntax and dependencies
- Clear Docker build cache:
  ```bash
  docker builder prune
  docker compose build --no-cache <service>   # one service at a time; to rebuild everything, re-run ./build.sh (Windows: .\build.ps1)
  ```

### Network Connectivity Issues

**Error:** `network unreachable` or `DNS resolution failed`

**Solution:**
- Check if your firewall is blocking Docker network traffic
- Configure DNS settings in docker-compose.yml if needed
- For corporate networks, configure proxy settings:
  ```bash
  export HTTP_PROXY=http://proxy.company.com:8080
  export HTTPS_PROXY=http://proxy.company.com:8080
  ```

### Remote Access Issues

**Error:** Cannot connect from another machine on the network

**Solution:**
- Verify all containers are running: `docker compose ps`
- Check that port 80 is open in your firewall (see Remote Access section above)
- Confirm you're using the correct server IP address
- Test local access first: `http://localhost`
- Check nginx logs: `docker logs ars0n-framework-v2-nginx-1`
- Verify nginx container is running and healthy

### Windows-Specific Issues

**Error:** `WSL 2 installation is incomplete` or `Hyper-V not enabled`

**Solution:**
- Enable WSL 2: `wsl --install`
- Enable Hyper-V: `Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All`
- Restart your computer after making these changes

### Mac-Specific Issues

**Error:** `Docker Desktop is not running` or `resource limits exceeded`

**Solution:**
- Increase Docker Desktop memory allocation (8GB+ recommended)
- Ensure Docker Desktop has necessary permissions
- Check macOS security settings for Docker

### Linux-Specific Issues

**Error:** `cgroup memory limit exceeded` or `seccomp not supported`

**Solution:**
- Update your kernel to a recent version
- Install required packages:
  ```bash
  sudo apt install linux-modules-extra-$(uname -r)
  ```
- Configure cgroup limits in /etc/docker/daemon.json

### Getting Help

**⚠️ IMPORTANT:** Before asking for help, please ensure you've provided all the information requested below. Without these details, it becomes very difficult for rs0n to assist you effectively, and will significantly delay response times.

#### When to Use Discussions vs Issues

**Use Discussions** for:
- Installation and setup problems
- Docker configuration issues
- Environment-specific problems
- Questions about getting the tool running

**Use Issues** for:
- Bugs in the tool itself (after it's successfully running)
- Feature requests
- Security vulnerabilities
- Problems with tool functionality

#### Discussion Template (Installation/Setup Issues)

If you're having trouble getting the Ars0n Framework to run, create a **Discussion** and copy/paste this template:

```markdown
## System Information
- Operating System: [Windows 11 / macOS 14.1 / Ubuntu 22.04 / etc.]
- Docker Version: [Output of `docker --version`]
- Docker Compose Version: [Output of `docker compose version`]
- Available RAM: [How much RAM your system has]
- Available Disk Space: [How much free disk space]

## Error Details
- Complete error message(s):
- Step where the error occurred:
- What you were trying to do when the error happened:

## Troubleshooting Steps Taken
- [ ] Verified Docker installation with `docker run hello-world`
- [ ] Verified Docker Compose with test manifest
- [ ] Checked container logs: `docker compose logs [service-name]`
- [ ] Verified system meets minimum requirements
- [ ] Tried a clean build with the script: `./build.sh` (Mac/Linux) or `.\build.ps1` (Windows)

## Container Logs
    [Paste the output of: docker compose logs [relevant-service-name]]

## Additional Context
- Are you running this in a corporate/enterprise environment?
- Do you have any security software that might interfere with Docker?
- Have you successfully run other Docker containers on this system?
```

#### Issue Template (Tool Functionality Problems)

If the Ars0n Framework is running but you're experiencing issues with the tool itself, create an **Issue** and copy/paste this template:

```markdown
## Environment
- Operating System: [Windows 11 / macOS 14.1 / Ubuntu 22.04 / etc.]
- Docker Version: [Output of `docker --version`]
- Docker Compose Version: [Output of `docker compose version`]
- Ars0n Framework Version: [Current version you're running]

## Bug Description
- What were you trying to do?
- What happened instead?
- What did you expect to happen?

## Steps to Reproduce
1. [Step 1]
2. [Step 2]
3. [Step 3]
4. [Continue as needed]

## Error Messages
    [Paste any error messages, stack traces, or console output]

## Browser Console Logs
    [If applicable, paste browser console errors]

## Screenshots
[If applicable, include screenshots of the issue]

## Additional Information
- Does this happen with all targets or specific ones?
- Does this happen consistently or intermittently?
- Any recent changes to your environment?
```

#### Before Submitting

1. **Search existing Discussions/Issues** - Your problem may already be solved
2. **Test with the hello-world container** - Ensure Docker is working correctly
3. **Check the troubleshooting section above** - Many common issues are already covered
4. **Provide complete logs** - Partial information makes debugging much harder
5. **Be specific** - "It doesn't work" doesn't help; describe exactly what happens

**Remember:** The more complete information you provide, the faster rs0n can help you resolve your issue!

## Frequently Asked Questions

### General Questions

**Q: What makes the Ars0n Framework v2 different from other bug bounty tools?**  
A: The Ars0n Framework v2 is fundamentally an **educational tool** designed to help people "earn while they learn" bug bounty hunting. Unlike other tools that require extensive knowledge to use effectively, this framework enforces rs0n's proven methodology through the UI design - making it literally impossible to use incorrectly. It includes comprehensive educational content ("Help Me Learn!") and will feature dynamic lesson plans that teach manual testing techniques using real targets. While experienced hunters can use it headless with scripts, the primary mission is education.

**Q: Do I need to be an expert to use this tool?**  
A: No! The framework is specifically designed to help beginners start real bug bounty hunting on day one. The UI forces you through the correct methodology, and the "Help Me Learn!" sections provide educational content explaining each step. However, advanced users will also find powerful features and customization options.

**Q: Is this tool free to use?**  
A: Yes, the Ars0n Framework v2 is completely free and open-source under the GPL-3.0 license. However, some integrated tools (like SecurityTrails, Censys, Shodan) require API keys that may have associated costs for extended usage.

**Q: Can I use this for commercial/professional penetration testing?**  
A: Yes, the framework can be used for legitimate security testing. However, always ensure you have proper authorization before testing any targets. The GPL-3.0 license allows commercial use, but you must comply with the license terms if you redistribute modified versions.

### Setup and Installation

**Q: What are the system requirements?**  
A: You need Docker and Docker Compose installed with at least 8GB of RAM and several GB of free disk space. The framework runs on Windows, macOS, and Linux. See the installation section for detailed requirements.

**Q: Why does the initial setup take so long?**  
A: The first run downloads and builds 50+ Docker containers for all the integrated tools. This can take 30-60 minutes depending on your internet connection. Subsequent startups are much faster since the containers are already built.

**Q: Do I need API keys to use the framework?**  
A: Many tools work without API keys, but you'll get significantly better results with API keys for services like SecurityTrails, Censys, Shodan, and others. The framework includes free/limited functionality for most tools, with enhanced capabilities when API keys are provided.

**Q: How do I configure API keys?**  
A: Navigate to Settings → API Keys in the web interface. The framework will guide you through setting up each service and validate that your keys are working correctly.

**Q: Can I access the framework from other machines on my network?**  
A: Yes! The framework uses nginx as a reverse proxy and is accessible from any machine on your network. Simply navigate to `http://<server-ip>` from any browser. You may need to open port 80 in your firewall. See the "Remote Access" section for detailed instructions.

### Usage Questions

**Q: Which workflow should I choose for my target?**  
A: 
- **Company Workflow:** Use when you want to discover all assets owned by an organization (e.g., "Google" or "Microsoft")
- **Wildcard Workflow:** Use when you want to find all subdomains under a specific domain (e.g., "*.example.com")  
- **URL Workflow:** Educational workflow for learning manual bug bounty techniques on specific targets (currently under development) - will provide dynamic lesson plans that teach real-world testing methodologies

**Q: How long do scans typically take?**  
A: Scan times vary greatly depending on target size and complexity:
- **Wildcard scans:** 30 minutes to several hours for large domains
- **Company scans:** Can take hours to days for large organizations with many assets
- **Individual tool scans:** Usually 5-30 minutes each

**Q: Can I run multiple scans simultaneously?**  
A: Yes, but be mindful of system resources and rate limits. The framework manages Docker containers efficiently, but running too many concurrent scans may impact performance or hit API rate limits.

**Q: What is the ROI score and how should I use it?**  
A: The ROI (Return on Investment) score predicts how likely a target is to contain vulnerabilities based on rs0n's bug bounty experience. Higher scores indicate targets worth prioritizing for manual testing. Focus on targets with scores above 100 for the best time investment.

**Q: How does the framework help me learn bug bounty hunting?**  
A: The framework is designed around the "earn while you learn" philosophy. It includes "Help Me Learn!" sections throughout the interface that explain the methodology, why each step matters, and what you're trying to achieve. The upcoming URL workflow will provide dynamic, personalized lesson plans that teach manual testing techniques using real targets - bridging the gap between theoretical knowledge and practical application. This hands-on approach with actual targets prepares you for real-world bug bounty challenges.

### Results and Data

**Q: Where are my scan results stored?**  
A: All results are stored in a PostgreSQL database within the Docker environment. You can export results through the web interface or access the database directly if needed.

**Q: Can I export my scan data?**  
A: Yes, the framework includes comprehensive export functionality. You can export results in various formats and share `.rs0n` files for collaboration or backup purposes.

**Q: How do I interpret the metadata results?**  
A: Metadata results provide detailed technical information about each discovered target, including technologies used, security headers, SSL configuration, and more. Higher-value targets typically have more complex technology stacks or security misconfigurations.

**Q: Can I import scan data from other tools?**  
A: The framework supports importing `.rs0n` files and has some compatibility with common formats. Check the import functionality in the web interface for current supported formats.

### Troubleshooting

**Q: The framework isn't starting properly. What should I check?**  
A: 
1. Verify Docker is running: `docker run hello-world`
2. Check available resources (8GB+ RAM, sufficient disk space)
3. Review container logs: `docker compose logs [service-name]`
4. Ensure the published ports aren't in use by other applications: 80 (all interfaces), and 3001 and 8000 (`127.0.0.1` only; 8000 only with the `ai` profile). Other ports stay inside the Docker network and are not published.

**Q: Scans are failing or producing no results. What's wrong?**  
A: Common causes include:
- Missing or invalid API keys for external services
- Network connectivity issues or firewall blocking outbound connections
- Rate limiting from external services
- Invalid target format or unreachable targets

**Q: The web interface is slow or unresponsive. How can I fix this?**  
A: Try:
- Increase Docker memory allocation to 8GB or more
- Restart the framework: `docker compose restart`
- Clear browser cache and reload the page
- Check system resources aren't exhausted

**Q: Can I run this in a corporate environment with restricted internet access?**  
A: You may encounter limitations since many tools require internet access to external APIs and databases. Configure proxy settings if needed and check with your IT department about Docker usage policies.

### Contributing and Support

**Q: How can I report bugs or request features?**  
A: Use GitHub Issues for bugs in the tool functionality and GitHub Discussions for installation/setup problems. Please provide detailed information including system details, error messages, and steps to reproduce.

**Q: Can I contribute to the project?**  
A: Yes! The project is open-source and welcomes contributions. Check the repository for contribution guidelines and current development priorities.

**Q: Is there a community or Discord server?**  
A: The community is the free forum at [rs0n.win](https://rs0n.win). There is no Discord server. For updates, follow [YouTube](https://www.youtube.com/@rs0n_live) (`@rs0n_live`), [LinkedIn](https://www.linkedin.com/company/ars0n-security/) (Ars0n Security), and [X](https://x.com/ars0nsecurity) (`@ars0nsecurity`).

**Q: How often is the framework updated?**  
A: Updates depend on rs0n's availability as this is a passion project balanced with full-time work and family commitments. Critical bugs are prioritized, with new features added as time permits.

### Legal and Ethical

**Q: Is it legal to use this tool?**  
A: The tool itself is legal, but you must only use it against targets you own or have explicit permission to test. Always ensure you have proper authorization before conducting any security testing.

**Q: What should I do if I find vulnerabilities?**  
A: Follow responsible disclosure practices:
- Report findings through the target's official bug bounty program if available
- Contact the organization's security team directly if no program exists
- Never exploit vulnerabilities for personal gain or malicious purposes
- Give organizations reasonable time to fix issues before public disclosure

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

This project is licensed under the GNU General Public License v3.0 (GPL-3.0). This means:

- You can freely use, modify, and distribute this software
- If you distribute modified versions, you must:
  - Make your source code available
  - Include the original copyright notice
  - Use the same license (GPL-3.0)
  - Document your changes

For more details, see the [LICENSE](LICENSE) file in the repository.

<p align="right">~ by rs0n w/ ❤️</p>
<p align="center"><em>Copyright (C) 2025-2027 Ars0n Security</em></p>
