# Third-Party Notices & Tool Attribution

**Ars0n Framework v2** itself is licensed under the **GNU General Public License v3.0 (`GPL-3.0`)** (see [LICENSE](./LICENSE)).

This repository orchestrates and packages independent open-source security tools inside isolated Docker containers (`docker/<tool>/`) alongside standard runtime libraries (`server/go.mod`, `client/package.json`, `docker/mcp-server/package.json`, `docker/session-keeper/package.json`). Each third-party project remains the copyright of its respective authors and is governed by its own upstream open-source license.

## Core Runtime Dependencies

| Component | Upstream Project | License |
|---|---|---|
| Database | PostgreSQL (`postgres:18.6-trixie`) | PostgreSQL License |
| Web Edge | nginx (`nginx:1.31.9-alpine3.24-slim`), Caddy (`caddy:2.10-alpine`) | BSD-2-Clause / Apache-2.0 |
| Go API | Go standard library, `gorilla/mux`, `jackc/pgx`, `go-webauthn/webauthn`, `pquerna/otp`, `golang.org/x/crypto` | BSD-3-Clause / MIT / Apache-2.0 |
| Web UI | React 19, Vite, Bootstrap 5, React-Bootstrap, Bootstrap Icons, TanStack Query, Fontsource Quantico, `react-force-graph-2d`, `js-yaml`, `react-window`, `@xyflow/react` (13.1.0) | MIT / SIL OFL 1.1 |
| MCP Server | `@modelcontextprotocol/sdk`, Express 5, `pg`, `zod` | MIT |
| Session Keeper | Node.js 24, Puppeteer, Debian Chromium | MIT / Apache-2.0 / BSD-3-Clause |

## Bundled Security Tool Containers (`docker/<tool>/`)

| Container | Upstream Project | Upstream Repository | License (Check Upstream) |
|---|---|---|---|
| `amass` (ephemeral) | OWASP Amass | https://github.com/owasp-amass/amass | Apache-2.0 |
| `arjun` | Arjun | https://github.com/s0md3v/Arjun | GPL-3.0 |
| `assetfinder` | Assetfinder | https://github.com/tomnomnom/assetfinder | MIT |
| `cacheboom` | CacheBoom | https://github.com/omranisecurity/CacheBoom | MIT |
| `cewl` | CeWL | https://github.com/digininja/CeWL | CC-BY-SA / GPL |
| `clairvoyance` | Clairvoyance | https://github.com/nikitastupin/clairvoyance | Apache-2.0 |
| `cloud_enum` | cloud_enum | https://github.com/initstring/cloud_enum | GPL-3.0 |
| `commix` | Commix | https://github.com/commixproject/commix | GPL-3.0 |
| `dalfox` | Dalfox | https://github.com/hahwul/dalfox | MIT |
| `dnsx` | ProjectDiscovery dnsx | https://github.com/projectdiscovery/dnsx | MIT |
| `domdig` | DOMDig | https://github.com/fcavallarin/domdig | GPL-3.0 |
| `ffuf` | ffuf | https://github.com/ffuf/ffuf | MIT |
| `forbidden` | Forbidden | https://github.com/ivan-sincek/forbidden | MIT |
| `gau` (ephemeral) | gau (GetAllURLs) | https://github.com/lc/gau | MIT |
| `ghauri` | Ghauri | https://github.com/r0oth3x49/ghauri | MIT |
| `git-dumper` | git-dumper | https://github.com/arthaud/git-dumper | MIT |
| `github-recon` | github-search | https://github.com/gwen001/github-search | MIT |
| `gittools` | GitTools | https://github.com/internetwache/GitTools | MIT |
| `gospider` | GoSpider | https://github.com/jaeles-project/gospider | MIT |
| `graphql-cop` | graphql-cop | https://github.com/dolevf/graphql-cop | BSD-3-Clause |
| `graphw00f` | graphw00f | https://github.com/dolevf/graphw00f | BSD-3-Clause |
| `http2smugl` | http2smugl | https://github.com/neex/http2smugl | MIT |
| `httpx` | ProjectDiscovery httpx | https://github.com/projectdiscovery/httpx | MIT |
| `jwt-tool` | jwt_tool | https://github.com/ticarpi/jwt_tool | GPL-3.0 |
| `katana` | ProjectDiscovery katana | https://github.com/projectdiscovery/katana | MIT |
| `lfihunt` | LFIHunt | https://github.com/Chocapikk/LFIHunt | MIT |
| `lfimap` | LFImap | https://github.com/hansmach1ne/LFImap | MIT |
| `linkfinder` | LinkFinder | https://github.com/GerbenJavado/LinkFinder | MIT |
| `mantra` | Mantra | https://github.com/brosck/mantra | GPL-3.0 |
| `metabigor` | Metabigor | https://github.com/j3ssie/metabigor | MIT |
| `nomore403` | nomore403 | https://github.com/devploit/nomore403 | MIT |
| `nuclei` | ProjectDiscovery nuclei & templates | https://github.com/projectdiscovery/nuclei | MIT |
| `pphack` | pphack | https://github.com/edoardottt/pphack | GPL-3.0 |
| `recollapse` | REcollapse | https://github.com/0xacb/recollapse | MIT |
| `shuffledns` | ProjectDiscovery shuffledns | https://github.com/projectdiscovery/shuffledns | MIT |
| `smugglex` | smugglex | https://github.com/hahwul/smugglex | MIT |
| `snallygaster` | snallygaster | https://github.com/hannob/snallygaster | CC0-1.0 |
| `sqlidetector` | SQLiDetector | https://github.com/eslam3kl/SQLiDetector | MIT |
| `sqlmap` | sqlmap | https://github.com/sqlmapproject/sqlmap | GPL-2.0 |
| `ssrfmap` | SSRFmap | https://github.com/swisskyrepo/SSRFmap | MIT |
| `sstimap` | SSTImap | https://github.com/vladko312/SSTImap | GPL-3.0 |
| `subdomainizer` | SubDomainizer | https://github.com/nsonaniya2010/SubDomainizer | GPL-3.0 |
| `subfinder` | ProjectDiscovery subfinder | https://github.com/projectdiscovery/subfinder | MIT |
| `tinja` | TInjA | https://github.com/Hackmanit/TInjA | Apache-2.0 |
| `trufflehog` | TruffleHog | https://github.com/trufflesecurity/trufflehog | AGPL-3.0 (isolated CLI container) |
| `upload-bypass` | Upload_Bypass | https://github.com/sAjibuu/Upload_Bypass | MIT |
| `waybackurls` | waybackurls | https://github.com/tomnomnom/waybackurls | MIT |
| `wcvs` | Web-Cache-Vulnerability-Scanner | https://github.com/Hackmanit/Web-Cache-Vulnerability-Scanner | Apache-2.0 |
| `x8` | x8 | https://github.com/Sh1Yo/x8 | MIT |
| `xssfuzz` | xssFuzz | https://github.com/Asperis-Security/xssFuzz | MIT |

## Note on Tool Isolation

All third-party scanners run as separate, unmodified CLI binaries inside dedicated containers (`scanner-net`) invoked via command-line arguments over the Docker Execution Broker. Ars0n Framework v2 does not link proprietary or incompatible libraries into its Go API or React UI. If you spot any attribution omission or license correction, please open an issue or email `legal@ars0nsecurity.com`.
