---
title: Passive Discovery Tools - Gau, Passive OSINT, Assetfinder, and CTL Integration
type: lesson
summary: Understanding the unique capabilities and optimal integration of passive subdomain discovery tools enables comprehensive coverage of different discovery vectors and data sources fo
---

Understanding the unique capabilities and optimal integration of passive subdomain discovery tools enables comprehensive coverage of different discovery vectors and data sources for maximum subdomain intelligence gathering.

## Gau: Historical URL and Archive Intelligence

Gau (GetAllUrls) provides comprehensive historical URL discovery by mining web archives, URL datasets, and public repositories to find URLs and subdomains that might not be currently active but provide valuable intelligence about organizational infrastructure and historical assets.

The tool accesses multiple historical data sources including the Internet Archive Wayback Machine, Common Crawl datasets, and OTX AlienVault to discover URLs and subdomains from historical web crawls and threat intelligence collections.

Gau's historical perspective often reveals development environments, staging servers, and legacy infrastructure that might still be accessible but are no longer actively maintained or publicly linked from current organizational websites.

The platform provides filtering capabilities that enable focused analysis of historical data by date ranges, URL patterns, and content types to identify the most relevant historical intelligence for current security assessment activities.

### Key points

- Historical URL discovery from multiple archive sources
- Access to Internet Archive and Common Crawl datasets
- Discovery of legacy and historical infrastructure
- Temporal filtering for focused historical analysis

### Examples

Historical URL discovery including subdomains

```text
gau example.com --subs
```

Temporal filtering for specific time periods

```text
gau example.com --from 2020 --to 2023
```

Filtering for specific file types and endpoints

```text
gau example.com | grep -E '\.js$|\.json$'
```

## Passive OSINT: Multi-Source Aggregation

Passive OSINT aggregates subdomains from multiple free, public reconnaissance sources in a single pass, unioning their results so a subdomain indexed by any one source is captured. It fills the role the classic Sublist3r tool once played, but without the fragile search-engine scraping that modern bot-detection and CAPTCHAs have rendered unreliable.

The tool queries free, key-less data sources that each observe the internet differently: RapidDNS and HackerTarget expose large passive-DNS datasets of previously observed hostname-to-IP mappings, and URLScan.io indexes hostnames seen while scanning submitted URLs.

Because each source is queried independently and best-effort, a single source being rate-limited or temporarily unavailable does not fail the scan - the remaining sources still contribute, and the union is deduplicated and validated so every result is a genuine subdomain of the target.

This passive approach never sends traffic to the target's own infrastructure; it only reads what third parties have already recorded, making it a quiet, low-risk first step that surfaces forgotten development, staging, and legacy hosts other observers have catalogued over time.

### Key points

- Unions several free, no-API-key passive sources in one pass
- Passive DNS (RapidDNS, HackerTarget) plus URL indexing (URLScan.io)
- Best-effort per source: one failing source doesn't fail the scan
- Sends no traffic to the target - reads only third-party records

### Examples

RapidDNS passive-DNS dataset (HTML table of hostnames)

```text
curl 'https://rapiddns.io/subdomain/example.com?full=1'
```

URLScan.io indexed hostnames for the domain (JSON)

```text
curl 'https://urlscan.io/api/v1/search/?q=domain:example.com'
```

HackerTarget hostsearch (subdomain,ip per line; free daily quota)

```text
curl 'https://api.hackertarget.com/hostsearch/?q=example.com'
```

## Assetfinder and CTL: DNS and Certificate Intelligence

Assetfinder provides fast DNS-based subdomain enumeration using multiple resolvers and data sources to discover DNS-resolvable subdomains with minimal infrastructure impact, focusing on speed and efficiency for rapid subdomain discovery.

Certificate Transparency Log (CTL) searches provide comprehensive access to public SSL certificate databases, revealing subdomains for which certificates have been issued including internal, development, and staging environments that organizations secure but don't publicly advertise.

These tools complement each other by providing both current DNS intelligence (Assetfinder) and historical certificate intelligence (CTL) that together create comprehensive coverage of subdomain discovery through official registration and certificate issuance records.

The combination provides authoritative subdomain intelligence based on official records (DNS and certificates) that can validate discoveries from other sources while providing unique intelligence not available through search engines or web archives.

## Practical tips

- Leverage Gau's historical intelligence to discover legacy infrastructure and development environments that might still be accessible but no longer actively maintained
- Use Passive OSINT to union several free public sources at once (RapidDNS, URLScan.io, HackerTarget), surfacing hosts other observers have catalogued without touching the target's own infrastructure
- Employ Assetfinder for rapid DNS-based discovery when speed and efficiency are priorities while maintaining comprehensive coverage of DNS-resolvable organizational assets
- Utilize CTL analysis to discover subdomains with issued certificates, including internal environments that organizations secure but don't publicly advertise
- Execute tools in parallel to maximize efficiency while ensuring comprehensive coverage across different discovery vectors and data source categories
- Cross-reference results between tools to identify subdomains discovered by multiple methods as these often represent the most reliable and significant organizational targets
- Document discovery patterns and tool effectiveness to inform optimization of passive discovery strategies for similar organizational targets in future assessments

## Further reading

- [Gau Usage Guide](https://github.com/lc/gau): GetAllUrls tool documentation and historical data analysis techniques
- [Passive Subdomain Sources Guide](https://sidxparab.gitbook.io/subdomain-enumeration-guide/passive-enumeration/passive-sources): Overview of the free, no-API-key passive sources this scan aggregates (RapidDNS, URLScan.io, HackerTarget), and others like them
- [Certificate Transparency Research](https://crt.sh/): Certificate transparency log analysis and subdomain discovery techniques
- [Assetfinder Usage](https://github.com/tomnomnom/assetfinder): Assetfinder tool documentation and DNS enumeration techniques
