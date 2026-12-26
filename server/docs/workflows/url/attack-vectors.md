---
title: Consolidate attack vectors
type: step
summary: A ranked list of inputs to attack.
---

## What this step is for

Turn endpoints into a ranked list of inputs to attack.

Consolidate gathers every input point from [Target URL endpoints](./endpoints.md), [Hidden vectors: chunking](./hidden-vectors-chunking.md) and [Hidden vectors: brute force](./hidden-vectors-brute-force.md). Investigate sends a harmless marker to each and records where it reflects. Triage ranks the vectors so every attack step starts with the most promising ones.

## What it needs

A URL scope target (for example `https://app.northwind.example`). No prior step is required to open this step.

## Do this

1. Review the requirements and configure any needed options on the cards in **Consolidate attack vectors**.
2. Start the tools (**Reflection probe**, **Triage**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

The step records non-empty results and unlocks downstream steps that depend on it. Empty results mean either nothing matched or a prerequisite or API key needs attention.

## The tools

- [Reflection probe](../../tools/reflection-probe.md): Which attack vectors reflect a harmless marker.
- [Triage](../../workflows/url/attack-vectors.md): Ranks attack vectors so the attack tools start with the best ones.

## What comes next

- [Cross-site scripting](./xss.md): Find inputs that let you run your own script in a user's browser. Each tool's Configure picks which vectors it runs on.
- [SQL and NoSQL injection](./sqli.md): Find inputs that reach a SQL or NoSQL query. Each tool's Configure picks which vectors it runs on.
- [Command injection and SSTI](./cmdi.md): Find inputs that reach a system command or a server-side template. Each tool's Configure picks which vectors it runs on.
- [Local file inclusion](./lfi.md): Find inputs that make the server read a local file. Each tool's Configure picks which vectors it runs on.
- [Server-side request forgery](./redirect-ssrf.md): Find inputs that redirect users or make the server send requests where you point it. Each tool's Configure picks which vectors it runs on.
- [Web cache poisoning](./cache.md): Find responses a cache stores and serves to other users. Each tool's Configure picks which vectors it runs on.
- [Request smuggling](./smuggling.md): Find front-end and back-end servers that disagree on where a request ends. Each tool's Configure picks which vectors it runs on.
- [Miscellaneous](./misc.md): Test file uploads, JSON web tokens and prototype pollution. Each tool's Configure picks which vectors it runs on.

## Questions

### What exactly is an attack vector, and why is it the unit everything below tests?

A URL is not a test. The same path can accept different verbs, different parameter combinations, and input in several different places, and each of those reaches different code. Meanwhile the same URL captured forty times during a crawl with forty different search terms is one test, not forty.

A vector resolves that. Its identity is the verb, the host, the path, the set of parameters in play, and the single insertion point being targeted. Two captures agreeing on all of those are the same vector regardless of how different the values looked, and two differing on any of them are different vectors even when the URL looks identical.

The parameter set is part of the identity because applications branch on which parameters are present, not just their values. A search called with a term alone may run one query; called with a term and a category filter it may run a completely different one that reaches code the first never touched.

[Go deeper](../../lessons/urlAttackVectorsMethodology.md)

### What are the five insertion points and why do the unusual ones matter most?

A payload can go in the query string, the request body, a header, a cookie, or the path. Query and body get the overwhelming majority of attention from testers, and therefore from the developers who wrote the validation, which is precisely why the other three are worth your time: input arriving somewhere unexpected is input that was probably never filtered.

Headers reach logs, generated URLs, and cache keys. Cookies get trusted because the server set them, which is not a guarantee of anything. Path segments matter wherever a URL maps onto a file, a template, or a record.

Check the spread before you scan. If the list contains zero header vectors and zero path vectors, every scan below will report nothing wrong with headers or paths, not because they are safe but because nothing was ever sent there. That is a coverage gap that reads exactly like a clean result.

[Go deeper](../../lessons/urlAttackVectorsInsertionPoints.md)

### Where do vectors come from, and what does consolidation fail to recover?

Four sources feed this list. The manual crawl gives depth, authentication, and full request bytes. Endpoint discovery gives breadth and history. The hidden-parameter tools find inputs the application never advertises. The fuzzer finds resources nothing links to.

Consolidation deduplicates and merges, but it cannot invent what was never captured. A form you did not submit during the crawl produces no body vector, and no amount of consolidating will conjure one. On the reference target a subscribe form was never submitted, so it never became a vector, so every scanner reported clean on it, and it held a real cross-site scripting vulnerability.

So read the list critically before scanning. Pull up the application, list its features from memory, and confirm each one appears. Anything missing is a hole you can still close by crawling that feature or adding the vector by hand, and it is far cheaper to fix now than to discover later.

[Go deeper](../../lessons/urlAttackVectorsSources.md)
