---
title: URL & Endpoint Discovery - Expanding the Attack Surface
type: lesson
summary: After manually exploring the app, endpoint discovery uses automated tools to find every URL, API route, and resource the application exposes - including the ones that aren't linked
---

After manually exploring the app, endpoint discovery uses automated tools to find every URL, API route, and resource the application exposes - including the ones that aren't linked anywhere. A vulnerability you never find an endpoint for is a vulnerability you'll never test.

## Why the Visible App Is Only the Tip of the Iceberg

Most of a modern web application is invisible to a casual click-through. Single-page apps load their real functionality from JavaScript. APIs expose dozens of routes the UI only uses a few of. Older versions of the site left behind endpoints that were quietly de-linked but never deleted. And features gated behind conditions (a certain account type, a feature flag) never appear for you at all.

Attackers - and successful bug bounty hunters - deliberately go after this hidden surface, because it's where the weak spots concentrate. A forgotten /api/v1/ route from two years ago rarely gets the same security review as today's front page. An admin endpoint that isn't linked is still reachable if you know its path.

Endpoint discovery is how you make the invisible visible. By combining crawling, archive mining, and JavaScript analysis, you turn 'the ten pages I saw' into 'the two hundred URLs this app actually exposes' - and each new endpoint is a fresh chance to find a bug.

### Key points

- SPAs and APIs hide most of their surface from a casual browse
- Old, de-linked endpoints often remain live and under-protected
- Hidden and forgotten surface is where bugs concentrate
- More discovered endpoints means more chances to find vulnerabilities

## Active Crawling vs. Passive Discovery

There are two fundamentally different ways to find endpoints, and you want both. Active crawling means a tool actually visits the application, downloads pages, and follows the links and JavaScript it finds - building a map of the app as it exists right now.

Passive discovery means a tool asks someone else what URLs they've already seen. Services like the Internet Archive's Wayback Machine and Common Crawl have been recording URLs across the web for years. Querying them for your target's domain returns historical URLs the live app may no longer link to - a goldmine of deprecated and forgotten endpoints.

The two approaches find different things and rarely overlap completely. Active crawling captures the current app including JavaScript-driven routes; passive discovery captures history and breadth. Running both, then merging the results, gives the most complete picture of the attack surface.

### Key points

- Active crawling maps the app as it exists now (links + JavaScript)
- Passive discovery recovers historical URLs from public archives
- The two techniques find largely different endpoints
- Combining them yields the most complete attack surface

## Practical tips

- Always run both active crawlers and passive archive tools - they find different endpoints
- Feed your authenticated session to the crawlers so they reach logged-in functionality
- Pay special attention to old, versioned API routes (/api/v1) surfaced by archive tools
- Treat every discovered endpoint as a lead, not a finding - testing comes later
- Re-run discovery periodically; apps change and new endpoints appear

## Further reading

- [OWASP WSTG - Information Gathering](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/): Techniques for discovering an application's content and endpoints
- [The Wayback Machine](https://web.archive.org/): The public archive that passive URL discovery tools query
