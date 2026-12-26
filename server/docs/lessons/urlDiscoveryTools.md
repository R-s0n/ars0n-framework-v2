---
title: The Endpoint Discovery Toolkit - Katana, GoSpider, Waybackurls, GAU, LinkFinder
type: lesson
summary: Each discovery tool finds endpoints a different way.
---

Each discovery tool finds endpoints a different way. Understanding what each one does - and why you run all of them - is the difference between a shallow endpoint list and a complete one.

## Active Crawlers: Katana and GoSpider

Katana (from ProjectDiscovery) is a fast, modern crawler. It fetches pages, parses both HTML and JavaScript for links, and can optionally drive a headless browser to render the page and catch links that only appear after JavaScript runs. It's the workhorse for mapping a single-page application's live structure.

GoSpider is a complementary active crawler. It extracts URLs from page links, HTML forms, robots.txt, sitemap.xml, and inline JavaScript, and can pull in archive data too. Running it alongside Katana is worthwhile because crawlers differ in how they parse pages and follow links, so each catches endpoints the other misses.

Both crawlers benefit hugely from an authenticated session. If you provide a valid cookie or token, they can crawl the logged-in application - where most of the interesting, sensitive functionality (and most of the bugs) live.

### Key points

- Katana: fast crawler, parses HTML + JS, optional headless rendering
- GoSpider: pulls URLs from links, forms, robots.txt, sitemaps, and JS
- Run both - different crawlers catch different endpoints
- Give crawlers a session so they reach authenticated functionality

### Examples

Crawl with JavaScript parsing, depth 3

```text
katana -u https://target -jc -d 3
```

Crawl including sitemap/robots/archive sources

```text
gospider -s https://target -d 2 --other-source
```

## Passive Archive Tools: Waybackurls and GAU

Waybackurls queries the Wayback Machine for every URL it has ever archived for a domain and prints them out. It requires no interaction with the target at all - the URLs come from a third-party archive - making it fast, stealthy, and great for finding history.

GAU (GetAllUrls) does the same idea but pulls from multiple sources at once: the Wayback Machine, Common Crawl, URLScan, and others. Because it aggregates several archives, it typically returns a broader set of historical URLs than any single source.

The value of these tools is recovering the past. Endpoints that were removed from the UI, old API versions, debug pages that shipped once, and parameters that used to exist all show up here. Old endpoints are frequently the least maintained and least protected - prime bug bounty territory.

### Key points

- Waybackurls: URLs from the Internet Archive for the domain
- GAU: aggregates Wayback + Common Crawl + URLScan and more
- Both are passive - no requests to the target are required
- They excel at finding deprecated and forgotten endpoints

### Examples

Historical URLs from the Wayback Machine

```text
echo target.com | waybackurls
```

Aggregated historical URLs including subdomains

```text
echo target.com | gau --subs
```

## JavaScript Analysis: LinkFinder

Modern applications define most of their API surface in JavaScript - the frontend code knows every endpoint it can call. LinkFinder parses JavaScript files and extracts the endpoints, API paths, and routes referenced inside them using pattern matching.

This finds things no crawler can reach by clicking: API routes that are only called under specific conditions, admin endpoints referenced in code but never shown to your account, and internal paths a developer hardcoded. In a single-page app, LinkFinder is often the single most productive discovery tool.

Because it works on the JavaScript you've already downloaded, LinkFinder pairs naturally with the crawlers: the crawlers find and fetch the JS files, and LinkFinder mines them for the hidden API surface those files describe.

### Key points

- LinkFinder extracts endpoints and API paths from JavaScript files
- It reveals API routes crawlers can't reach by clicking
- Especially powerful against single-page applications
- Pairs with crawlers, which locate the JS files to analyze

## Practical tips

- Run active + passive + JS analysis together for maximum coverage
- Katana with headless mode catches JS-rendered links static crawlers miss
- GAU with the subdomains option can surface endpoints across the whole target
- Grep LinkFinder output for /api, /admin, /internal, and version numbers
- De-duplicate before you review - raw output is mostly noise

## Further reading

- [Katana (ProjectDiscovery)](https://github.com/projectdiscovery/katana): Fast crawler with JS parsing and headless mode
- [gau (GetAllUrls)](https://github.com/lc/gau): Fetches known URLs from multiple archive sources
- [LinkFinder](https://github.com/GerbenJavado/LinkFinder): Discovers endpoints inside JavaScript files
