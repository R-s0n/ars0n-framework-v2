---
title: Request smuggling
type: step
summary: Front and back ends that disagree on a request.
---

## What this step is for

Find front-end and back-end servers that disagree on where a request ends. Each tool's Configure picks which vectors it runs on.

## What it needs

Consolidated attack vectors from [Consolidate attack vectors](./attack-vectors.md).

## Do this

1. Review the requirements and configure any needed options on the cards in **Request smuggling**.
2. Start the tools (**smugglex**, **http2smugl**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [smugglex](../../tools/smugglex.md): HTTP request smuggling: CL.TE, TE.CL and CL.0.
- [http2smugl](../../tools/http2smugl.md): HTTP/2 to HTTP/1.1 downgrade smuggling.

## What comes next

Review your findings in **Notes**, export reports, or continue with the remaining steps in the rail.

## Questions

### What is a desync, and why is this the class to be most careful with?

HTTP has two ways to say how long a body is, a Content-Length header and chunked transfer encoding. When a front-end proxy and a back-end server resolve a conflict between them differently, the bytes between the two interpretations become the start of what the back end considers the next request.

That leftover sits at the front of the connection waiting for the next real request to be appended to it, so the next user's request gets combined with your prefix. That is what lets this class redirect other users' requests, poison a shared cache, capture request data, or reach endpoints the front end would have refused.

Everything about it affects other people by design, and a desynchronised connection can break traffic for unrelated users. Many programs restrict this class for exactly that reason, so read the rules first, keep the volume low, and prefer establishing that the desync exists over exploiting it.

[Go deeper](../../lessons/urlSmugglingMethodology.md)

### What do smugglex and http2smugl cover, and why do they produce false positives?

smugglex works the classic ground of requests carrying both a Content-Length and a chunked encoding in the orderings and obfuscations that make two ends disagree. http2smugl targets what happens when a front end speaks HTTP/2 and downgrades to HTTP/1.1 for the back end, where length information has to be rewritten. The two families barely overlap, so run both.

Both detect primarily by timing: a request crafted so a vulnerable server waits for bytes that never arrive produces a timeout, while a correct server responds normally. That makes a timeout the signal, and a timeout has many innocent causes.

There are at least four: the target is slow under load, a rate limiter has started delaying you, a WAF is holding the connection, or the network hiccupped. All four look identical to the tool, so a single timing-based hit is a lead rather than a finding.

[Go deeper](../../lessons/urlSmugglingTools.md)

### How do I tell a real desync from a slow server?

The evidence is not that one request was slow. It is that a request crafted to desynchronise behaves differently from an otherwise identical request crafted not to, consistently across repetitions. That differential rules out load and jitter, because both would affect the two variants equally.

Interleave the two variants rather than running them in blocks, so a change in the target's condition partway through cannot masquerade as a difference between them. Repeat until the pattern is unmistakable and record the actual timings rather than your impressions.

Once the differential holds up you have enough to report. Full exploitation involves capturing another user's request or poisoning something shared, both of which affect real people and are usually beyond what you are authorised to do. Describe what the desync permits instead, and report it quickly, because it is dangerous while it exists.

[Go deeper](../../lessons/urlSmugglingValidation.md)
