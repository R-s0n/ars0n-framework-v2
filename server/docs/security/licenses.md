---
title: Licenses
type: reference
summary: GPL-3.0 and the licenses of the tools inside.
---

## The list

**Ars0n Framework v2** is free, open-source software licensed under the **GNU General Public License v3.0 (`GPL-3.0`)** with no Contributor License Agreement (CLA). You are free to run, study, fork, modify, and self-host the framework under the terms in the repository `LICENSE` file.

### Core runtime dependencies

| Component | Upstream project | License |
| --- | --- | --- |
| Database | PostgreSQL (`postgres:18.6-trixie`) | PostgreSQL License |
| Web edge | nginx (`nginx:1.31.9-alpine3.24-slim`), Caddy (`caddy:2.10-alpine`) | BSD-2-Clause / Apache-2.0 |
| Go API | Go standard library, `gorilla/mux`, `jackc/pgx`, `go-webauthn/webauthn`, `pquerna/otp`, `golang.org/x/crypto` | BSD-3-Clause / MIT / Apache-2.0 |
| Web UI | React 19, Vite, Bootstrap 5, React-Bootstrap, Bootstrap Icons, TanStack Query, Fontsource Quantico, `react-force-graph-2d`, `js-yaml`, `react-window`, `@xyflow/react` (13.1.0) | MIT / SIL OFL 1.1 |
| MCP server | `@modelcontextprotocol/sdk`, Express 5, `pg`, `zod` | MIT |
| Session keeper | Node.js 24, Puppeteer, Debian Chromium | MIT / Apache-2.0 / BSD-3-Clause |

### Bundled security tool containers (`docker/<tool>/`)

Each upstream security tool remains the copyright of its authors under its own open-source license:

| Container | Upstream project | License (check upstream) |
| --- | --- | --- |
| `amass` | OWASP Amass | Apache-2.0 |
| `arjun` | Arjun | GPL-3.0 |
| `assetfinder` | Assetfinder | MIT |
| `cacheboom` | CacheBoom | MIT |
| `cewl` | CeWL | CC-BY-SA / GPL |
| `clairvoyance` | Clairvoyance | Apache-2.0 |
| `cloud_enum` | cloud_enum | GPL-3.0 |
| `commix` | Commix | GPL-3.0 |
| `dalfox` | Dalfox | MIT |
| `dnsx` | ProjectDiscovery dnsx | MIT |
| `domdig` | DOMDig | GPL-3.0 |
| `ffuf` | ffuf | MIT |
| `forbidden` | Forbidden | MIT |
| `gau` | gau (GetAllURLs) | MIT |
| `ghauri` | Ghauri | MIT |
| `git-dumper` | git-dumper | MIT |
| `github-recon` | github-search | MIT |
| `gittools` | GitTools | MIT |
| `gospider` | GoSpider | MIT |
| `graphql-cop` | graphql-cop | BSD-3-Clause |
| `graphw00f` | graphw00f | BSD-3-Clause |
| `http2smugl` | http2smugl | MIT |
| `httpx` | ProjectDiscovery httpx | MIT |
| `jwt-tool` | jwt_tool | GPL-3.0 |
| `katana` | ProjectDiscovery katana | MIT |
| `lfihunt` | LFIHunt | MIT |
| `lfimap` | LFImap | MIT |
| `linkfinder` | LinkFinder | MIT |
| `mantra` | Mantra | GPL-3.0 |
| `metabigor` | Metabigor | MIT |
| `nomore403` | nomore403 | MIT |
| `nuclei` | ProjectDiscovery nuclei & templates | MIT |
| `pphack` | pphack | GPL-3.0 |
| `recollapse` | REcollapse | MIT |
| `shuffledns` | ProjectDiscovery shuffledns | MIT |
| `smugglex` | smugglex | MIT |
| `snallygaster` | snallygaster | CC0-1.0 |
| `sqlidetector` | SQLiDetector | MIT |
| `sqlmap` | sqlmap | GPL-2.0 |
| `ssrfmap` | SSRFmap | MIT |
| `sstimap` | SSTImap | GPL-3.0 |
| `subdomainizer` | SubDomainizer | GPL-3.0 |
| `subfinder` | ProjectDiscovery subfinder | MIT |
| `tinja` | TInjA | Apache-2.0 |
| `trufflehog` | TruffleHog | AGPL-3.0 (isolated CLI container) |
| `upload-bypass` | Upload_Bypass | MIT |
| `waybackurls` | waybackurls | MIT |
| `wcvs` | Web-Cache-Vulnerability-Scanner | Apache-2.0 |
| `x8` | x8 | MIT |
| `xssfuzz` | xssFuzz | MIT |

## Notes

- All third-party scanners execute as separate, unmodified CLI binaries inside isolated Docker containers on `scanner-net`, invoked via arguments over `docker-broker`. Ars0n Framework does not link incompatible libraries into its Go API or React UI.
- Full upstream repository links live in `THIRD_PARTY_NOTICES.md` and the complete GPL-3.0 text lives in `LICENSE` at the root of the repository.
- To report an attribution omission or license correction, open an issue on GitHub or email `legal@ars0nsecurity.com`.

## Related pages

- [Check what you downloaded](./check-what-you-downloaded.md)
- [Contribute](../whats-new/contribute.md)
- [How scanners are kept apart](./how-scanners-are-kept-apart.md)
