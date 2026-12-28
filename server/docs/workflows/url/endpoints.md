---
title: Target URL endpoints
type: step
summary: Merge every endpoint and check which are real.
---

## What this step is for

Merge every endpoint found so far and check which ones are real.

## What it needs

A URL scope target (for example `https://app.northwind.example`). No prior step is required to open this step.

## Do this

1. Review the requirements and configure any needed options on the cards in **Target URL endpoints**.
2. Start the tools (**Endpoint investigation**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

**Consolidate** leaves out addresses on hosts that are not in scope, and says how many. If an API is missing, its host probably waits for you. Click **Results** on **Manual crawling**, open **Hosts**, allow what your program covers, and consolidate again.

## What good looks like

The step records non-empty results and unlocks downstream steps that depend on it. Empty results mean either nothing matched or a prerequisite or API key needs attention.

## The tools

- [Endpoint investigation](../../tools/endpoint-investigation.md): Validates endpoints, then investigates the ones that exist.

## What comes next

- [Hidden vectors: chunking](./hidden-vectors-chunking.md): Find hidden parameters by sending candidate names in chunks.
- [Hidden vectors: brute force](./hidden-vectors-brute-force.md): Brute-force hidden content and parameters with wordlists.
- [403 and access bypass](./access-bypass.md): Find pages that answer 403 but open with a changed path, method or header.
- [GraphQL](./graphql.md): Find GraphQL endpoints and test what their schema exposes.
- [Secrets and data leaks](./sensitive-leak.md): Find secrets and sensitive data the target exposes.
- [Exposed Git directories](./exposed-git.md): Find Git directories the server exposes and rebuild the code from them.
- [Consolidate attack vectors](./attack-vectors.md): Turn endpoints into a ranked list of inputs to attack.

## Questions

### What is this consolidated endpoint inventory, and why is it the center of the URL workflow?

This is your unified attack-surface inventory for the target application: every endpoint discovered by crawling, archive mining, JavaScript analysis, and brute forcing, deduplicated and gathered in one place. It's the single source of truth you'll work from for the rest of the engagement.

It matters because scattered results are useless results. Multiple tools each producing their own output means you lose track of what's been found, what's been tested, and what's important. Consolidating into one reviewable list is what turns raw discovery into an actionable testing plan.

Think of it as the bridge between 'finding the app's surface' and 'actually hunting for bugs.' Everything upstream (discovery, brute forcing) feeds into this inventory; everything downstream (parameter enumeration, manual testing, threat modeling) draws targets out of it.

[Go deeper](../../lessons/urlTargetEndpointsMethodology.md)

### How do I read and understand the endpoint attack surface in front of me?

Group the endpoints into functional buckets so a big list becomes comprehensible: authentication (login, logout, reset, oauth), account/profile management, the core business features (whatever the app is actually for), file handling (upload/download/export), search and filtering, and API/admin/internal routes. Structure reveals where the interesting behavior lives.

Pay attention to the shape of each endpoint: which HTTP methods it accepts (GET vs POST/PUT/DELETE - write methods change state and are higher-risk), whether it takes parameters, whether it returns data or performs an action, and what status codes it gives. These properties tell you what kind of testing each endpoint invites.

Look for the standouts: routes that reference object IDs (IDOR candidates), endpoints that take a URL or filename as input (SSRF, path traversal, open redirect), anything that reflects your input, old API versions, and admin/debug paths. The inventory is where these patterns become visible across the whole app at once.

[Go deeper](../../lessons/urlTargetEndpointsAnalysis.md)

### How do I decide which endpoints to test first?

Prioritize by potential impact. Endpoints that touch money, personal data, authentication, or admin functionality are worth testing before a static marketing page. If a bug there would matter, it's higher priority. Ask 'what's the worst thing that could go wrong at this endpoint?' and start where the answer is worst.

Prioritize by likelihood too. Endpoints with parameters, write methods, object IDs, file handling, or clear trust boundaries are more likely to hold a bug than a parameterless static route. High-impact and high-likelihood endpoints are where you spend your time first.

Cross-reference with your manual-crawl notes and threat model. The endpoint that looked interesting while you were clicking around, the object IDs you wrote down, the mechanism you flagged - those observations, combined with the full inventory here, tell you exactly where to point parameter enumeration and manual testing.

Finally, use the inventory to track progress. As you test endpoints, note what you've covered and what you've found. On a large app you won't test everything, so a deliberate, prioritized pass over the inventory is how you make sure your limited time goes to the highest-value targets.

[Go deeper](../../lessons/urlTargetEndpointsPrioritization.md)
