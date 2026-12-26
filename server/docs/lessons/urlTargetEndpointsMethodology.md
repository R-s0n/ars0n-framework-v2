---
title: The Endpoint Inventory - Your Single Source of Truth
type: lesson
summary: The Target URL Endpoints inventory consolidates everything discovery and brute forcing found into one deduplicated, reviewable list.
---

The Target URL Endpoints inventory consolidates everything discovery and brute forcing found into one deduplicated, reviewable list. It's the hub of the URL workflow - the place where scattered tool output becomes an actionable testing plan.

## Why Consolidation Is the Point

By this stage, several tools have each produced their own pile of results: Katana's crawl, GoSpider's crawl, the Wayback/GAU archives, LinkFinder's JavaScript endpoints, and ffuf's brute-force hits. Left scattered, this is noise - you can't reason about an application from separate, overlapping, duplicate-filled output files.

The inventory merges all of that into one clean list of distinct endpoints. Deduplication and normalization mean each real endpoint appears once, so the count you see is the actual attack surface, not inflated by repeats. This is the difference between 'I ran some tools' and 'I understand this application's surface.'

Consolidation also preserves context: where an endpoint came from, what methods it takes, whether it has parameters. That metadata is what makes the list usable for prioritization rather than just a wall of URLs.

### Key points

- Multiple discovery tools produce scattered, overlapping output
- The inventory deduplicates and normalizes it into one clean list
- The result reflects the real attack surface, not inflated duplicates
- Preserved metadata (source, methods, params) makes the list actionable

## The Hub Between Discovery and Hunting

Everything upstream in the URL workflow - manual crawling, discovery, brute forcing - exists to populate this inventory. Everything downstream - parameter enumeration, manual testing, threat modeling, reporting - draws its targets out of it. The inventory is the pivot point where reconnaissance turns into hunting.

Because it's the single source of truth, it's also where you track coverage. On a real application you can't deeply test every endpoint, so you work through the inventory deliberately, marking what you've examined and what you've found. That discipline is what separates thorough hunters from ones who poke a few pages and move on.

Treat the inventory as a living document for the engagement. As you discover new endpoints (a hit leads to a new area, a JS file reveals a new API), they go in here; as you test, your notes accumulate here. It's the map you keep coming back to.

### Key points

- Upstream phases populate the inventory; downstream phases consume it
- It's where reconnaissance becomes actual vulnerability hunting
- Use it to track testing coverage across a large attack surface
- Keep it living - add new endpoints and notes as the engagement evolves

## Practical tips

- Always consolidate before testing - never work from raw, separate tool outputs
- Trust the deduplicated count as your real attack-surface size
- Keep the inventory open as your worklist while you hunt
- Mark endpoints as you test them so nothing important is skipped
- Add newly discovered endpoints back into the inventory as you go

## Further reading

- [OWASP WSTG - Map Application Architecture](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/10-Map_Application_Architecture/): Organizing what you discover into a usable map
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/): The full methodology your inventory feeds into
