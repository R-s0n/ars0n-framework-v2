---
title: Live target crawling
type: step
summary: Crawl the live app for endpoints.
---

## What this step is for

Crawl the live app for endpoints.

## What it needs

A URL scope target (for example `https://app.northwind.example`). No prior step is required to open this step.

## Do this

1. Review the requirements and configure any needed options on the cards in **Live target crawling**.
2. Start the tools (**Katana**, **GoSpider**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

The crawlers visit the target and the other hosts in scope. Links to hosts that you did not open or allow are kept, but not followed. You find these hosts under **Hosts** in the results of **Manual crawling**. See [What a URL target covers](../../guides/set-scope-rules.md#what-a-url-target-covers).

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [Katana](../../tools/katana.md): URLs, endpoints and linked assets crawled from the target's sites.
- [GoSpider](../../tools/gospider.md): URLs and subdomains crawled from pages and JavaScript.

## What comes next

- [Target URL endpoints](./endpoints.md): Merge every endpoint found so far and check which ones are real.

## Questions

### How do Katana, LinkFinder, Waybackurls, GAU, and GoSpider each discover endpoints differently?

Katana is a fast, modern crawler (from ProjectDiscovery) that loads pages, parses HTML and JavaScript, and can even drive a headless browser to follow dynamically-generated links. It's your primary active crawler for discovering the app's current, live structure.

GoSpider is another active crawler that's good at pulling URLs out of a page's links, forms, robots.txt, sitemaps, and inline JavaScript - a useful second opinion alongside Katana because different crawlers catch different things.

Waybackurls and GAU (GetAllUrls) are passive: they query public archives (the Wayback Machine, Common Crawl, URLScan, and others) for every URL ever recorded for the domain. This is how you find old, deprecated, and forgotten endpoints - including ones developers took out of the UI but never actually removed from the server.

LinkFinder specializes in JavaScript: it parses the app's JS files and extracts the endpoints, API paths, and routes referenced inside them. Because single-page apps define most of their API surface in JavaScript, LinkFinder often reveals API endpoints that no crawler would reach by clicking around.

[Go deeper](../../lessons/urlDiscoveryTools.md)

### How do I run these tools together and turn the raw results into a useful list of targets?

Run the active and passive tools together so their results complement each other: crawlers (Katana, GoSpider) map the live app, archive tools (Waybackurls, GAU) recover history, and LinkFinder mines the JavaScript. The framework runs each and stores the endpoints it finds against your target.

Raw output is always noisy and full of duplicates - the same URL with different query values, static assets (.png, .css, .woff), and out-of-scope third-party URLs. Consolidation and filtering (the next step in this workflow) deduplicate and normalize everything into a clean, unique endpoint list you can actually work through.

Once consolidated, read the list looking for the interesting stuff: API routes (/api/, /graphql, /v1/), admin and internal paths, anything that takes parameters, file-handling endpoints, and old versioned routes. These are the endpoints you'll feed into brute forcing, parameter enumeration, and manual testing.

Think of this phase as building your worklist. You're not testing for bugs yet - you're making sure that when you do, you test the whole application, not just the parts that happen to be linked from the front page.

[Go deeper](../../lessons/urlDiscoveryWorkflow.md)
