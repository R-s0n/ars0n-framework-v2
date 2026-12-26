---
title: Web cache poisoning
type: step
summary: Pages whose cached copy you can change.
---

## What this step is for

Find responses a cache stores and serves to other users. Each tool's Configure picks which vectors it runs on.

## What it needs

Consolidated attack vectors from [Consolidate attack vectors](./attack-vectors.md).

## Do this

1. Review the requirements and configure any needed options on the cards in **Web cache poisoning**.
2. Start the tools (**WCVS**, **CacheBoom**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [WCVS](../../tools/wcvs.md): Web cache poisoning through unkeyed headers and parameters.
- [CacheBoom](../../tools/cacheboom.md): Web cache deception and cache poisoning.

## What comes next

Review your findings in **Notes**, export reports, or continue with the remaining steps in the rail.

## Questions

### What makes cache poisoning possible, and how is deception different?

A cache decides whether two requests are the same by hashing part of them, typically the method, host, and path, and often little else. Everything outside that key is unkeyed, and unkeyed input that still changes the response is the entire vulnerability.

You send a request whose unkeyed part carries your payload, the cache stores the poisoned response under the ordinary key, and every subsequent visitor to that normal URL gets your content. That is why this is a stored attack even though nothing was written to the application's database.

Deception is the mirror image: you persuade the cache to store a response containing someone else's private data under a URL you can then request, usually by making a dynamic page look like a static asset to the cache while the application still serves the personalised version.

[Go deeper](../../lessons/urlCacheMethodology.md)

### How do WCVS and CacheBoom work, and how do they lose findings?

Unlike most tools here they do not test a parameter at an insertion point. They take a URL and vary the request around it, mostly headers, looking for anything unkeyed that changes the response. That is the right model for this class, because the payload usually goes in a header the vector list never captured, but it means the unit of work is the URL and you should choose cacheable pages deliberately.

They produce results on standard output, and when that output is captured without being flushed properly the findings can be lost after the tool has already found them. The scan succeeds, the tool prints its result, and nothing reaches whatever was reading it. The visible outcome is a clean scan.

The second silent failure is a cache that was never hit during the test. If nothing was cached, nothing can be poisoned, and the tool correctly reports nothing. Check the cache headers on a tested URL before believing a clean result.

[Go deeper](../../lessons/urlCacheTools.md)

### How do I prove a cache was poisoned without affecting real users?

The proof is three requests. A clean request recorded as the baseline, the poisoning request carrying your unkeyed payload, then a clean request from a fresh session showing your payload in a response that never carried it. That third request is the entire finding; the first two are setup.

This is the class where careless testing does visible damage, because a poisoned response is served to real visitors until the entry expires. Work on a URL nobody else uses by adding a unique meaningless query parameter, which normally produces a distinct cache entry only you will request.

Keep the payload harmless and identifiable, capture the cache status headers throughout, and tell the program which entry you affected and when so they can purge it. A report that names the affected cache key is far easier for a defender to clean up.

[Go deeper](../../lessons/urlCacheValidation.md)
