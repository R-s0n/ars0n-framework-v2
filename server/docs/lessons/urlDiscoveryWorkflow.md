---
title: From Raw Output to a Clean, Prioritized Endpoint List
type: lesson
summary: Discovery tools produce huge, messy, duplicated output.
---

Discovery tools produce huge, messy, duplicated output. This lesson covers how to consolidate that raw firehose into a clean list of unique endpoints, and how to read that list to find the URLs worth testing.

## Consolidation: Taming the Firehose

Multiple tools each dumping thousands of URLs produces enormous, overlapping output. The same endpoint appears many times with different query values; static assets (.js, .css, .png, fonts) flood the list; and out-of-scope third-party URLs sneak in. Raw, this is unusable.

Consolidation deduplicates and normalizes: it collapses identical paths, strips or normalizes query strings so /search?q=a and /search?q=b become one endpoint, drops static-asset noise, and keeps you inside scope. The framework's endpoint consolidation step does this and stores a clean, unique list against your target.

The goal is to turn '50,000 raw lines' into 'a few hundred distinct endpoints a human can actually review.' The quality of the endpoint list directly determines the quality of everything downstream - you can only test what's on the list.

### Key points

- Raw output is enormous, duplicated, and full of static-asset noise
- Consolidation deduplicates paths and normalizes query strings
- Filtering keeps you in scope and removes irrelevant assets
- The clean list is the input to every later testing step

## Reading the List: What's Actually Interesting

Once consolidated, scan the list for high-value patterns. API routes (/api/, /graphql, /rest/, /v1/, /v2/) are where data and logic live. Admin and internal paths (/admin, /internal, /debug, /actuator) suggest privileged functionality. Anything with parameters is a candidate for injection and IDOR testing.

Look for file-handling endpoints (upload, download, export, import, /files/), authentication routes (login, reset, oauth, token), and old versioned APIs - a v1 sitting next to a current v3 often means v1 is unmaintained. Unusual file extensions and paths that look internal or temporary (backup, test, tmp, .bak) are worth a closer look.

You're triaging, not testing. The output of this phase is a prioritized worklist: the endpoints most likely to yield bugs, ordered so that when you move into brute forcing, parameter enumeration, and manual testing, you start with the highest-value targets.

### Key points

- Prioritize API routes, admin/internal paths, and anything with parameters
- Old versioned APIs (v1 next to v3) are often under-maintained
- File-handling and auth endpoints are high-value mechanisms
- Produce a prioritized worklist - you're triaging, not yet testing

## Practical tips

- Deduplicate and normalize before reviewing - never eyeball raw tool output
- Grep the consolidated list for: api, graphql, admin, internal, upload, v1, token
- Keep static assets out of your worklist, but skim JS file paths as LinkFinder input
- Sort endpoints by 'has parameters' - parameterized routes are the richest targets
- Cross-reference discovered endpoints with your manual-crawl notes to spot the important ones

## Further reading

- [OWASP WSTG - Enumerate Applications on Webserver](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/04-Enumerate_Applications_on_Webserver/): Systematically enumerating application content
- [PortSwigger - API testing](https://portswigger.net/web-security/api-testing): Why API endpoints are high-value targets and how to test them
