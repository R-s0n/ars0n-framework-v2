---
title: Archive and JavaScript mining
type: step
summary: Past URLs and endpoints from scripts.
---

## What this step is for

Pull past URLs from web archives and endpoints from JavaScript files.

## What it needs

A URL scope target (for example `https://app.northwind.example`). No prior step is required to open this step.

## Do this

1. Review the requirements and configure any needed options on the cards in **Archive and JavaScript mining**.
2. Start the tools (**waybackurls**, **LinkFinder**, **GAU**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

Archives and scripts often name hosts that you have not seen yet. Tools leave them alone until you allow them under **Hosts** in the results of **Manual crawling**, or open a page there while recording. See [What a URL target covers](../../guides/set-scope-rules.md#what-a-url-target-covers).

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [waybackurls](../../tools/waybackurls.md): Every URL the Wayback Machine knows for the scoped hosts.
- [LinkFinder](../../tools/linkfinder.md): Endpoints read from crawled JavaScript files.
- [GAU](../../tools/gau.md): URLs and subdomains from four public web archives.

## What comes next

- [Target URL endpoints](./endpoints.md): Merge every endpoint found so far and check which ones are real.

## Questions

### What stage of the methodology are we at, and what are we trying to accomplish with URL and endpoint discovery?

We're in the URL/Endpoint Discovery phase - expanding the map of the single target application from the handful of pages you clicked through into the full set of URLs, API routes, and resources the app exposes. Manual crawling gave you depth; this step gives you breadth.

The objective is a comprehensive list of endpoints to test. Every URL, parameter, and API route is a potential place for a bug. Modern apps hide most of their surface in JavaScript, in old archived pages, and in routes that aren't linked from the homepage - so we combine several tools that each find endpoints a different way.

There are two complementary techniques here: active crawling (a tool loads the app and follows links/JavaScript, like Katana and GoSpider) and passive discovery (a tool asks public archives what URLs have ever been seen for this domain, like Waybackurls and GAU). Together they surface far more than either alone, including forgotten and deprecated endpoints that are often the least protected.

[Go deeper](../../lessons/urlDiscoveryMethodology.md)

### How do Katana, LinkFinder, Waybackurls, GAU, and GoSpider each discover endpoints differently?

Katana is a fast, modern crawler (from ProjectDiscovery) that loads pages, parses HTML and JavaScript, and can even drive a headless browser to follow dynamically-generated links. It's your primary active crawler for discovering the app's current, live structure.

GoSpider is another active crawler that's good at pulling URLs out of a page's links, forms, robots.txt, sitemaps, and inline JavaScript - a useful second opinion alongside Katana because different crawlers catch different things.

Waybackurls and GAU (GetAllUrls) are passive: they query public archives (the Wayback Machine, Common Crawl, URLScan, and others) for every URL ever recorded for the domain. This is how you find old, deprecated, and forgotten endpoints - including ones developers took out of the UI but never actually removed from the server.

LinkFinder specializes in JavaScript: it parses the app's JS files and extracts the endpoints, API paths, and routes referenced inside them. Because single-page apps define most of their API surface in JavaScript, LinkFinder often reveals API endpoints that no crawler would reach by clicking around.

[Go deeper](../../lessons/urlDiscoveryTools.md)
