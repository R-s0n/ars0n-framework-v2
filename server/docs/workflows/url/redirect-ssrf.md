---
title: Server-side request forgery
type: step
summary: Inputs that make the server send requests.
---

## What this step is for

Find inputs that redirect users or make the server send requests where you point it. Each tool's Configure picks which vectors it runs on.

## What it needs

Consolidated attack vectors from [Consolidate attack vectors](./attack-vectors.md).

## Do this

1. Review the requirements and configure any needed options on the cards in **Server-side request forgery**.
2. Start the tools (**REcollapse**, **Nuclei DAST**, **SSRFmap**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [REcollapse](../../tools/recollapse.md): SSRF from webhook URL payloads on every parameter.
- [Nuclei DAST](../../tools/nuclei-dast.md): SSRF, open redirect, RFI and XXE with fuzzing templates.
- [SSRFmap](../../tools/ssrfmap.md): Port scans and file reads through a confirmed SSRF.

## What comes next

Review your findings in **Notes**, export reports, or continue with the remaining steps in the rail.

## Questions

### Why are open redirect and SSRF in the same section when their severity is so different?

They start from the same input, a parameter holding a URL, and diverge on who follows it. If the browser follows it you have an open redirect, whose impact is modest alone and serious in combination: stealing an OAuth code through a redirect_uri, or a phishing link that starts on the real domain.

If the server follows it you have server-side request forgery, and that matters because the server sits somewhere you do not. It can reach internal services, administrative interfaces, and on cloud platforms the instance metadata endpoint that hands out credentials. The same parameter can be low or critical depending on which of the two it is.

Look past the obvious parameter names to features that fetch a URL by design: webhooks, link previews, image import by URL, PDF generation, feed readers, and connectivity tests. Those are the richest SSRF surface, because fetching a remote URL is their whole purpose.

[Go deeper](../../lessons/urlRedirectSsrfMethodology.md)

### How do Nuclei DAST, REcollapse, and SSRFmap fit together?

They are a pipeline rather than three alternatives, and there are two detectors, not one. REcollapse is this framework's own scan: REcollapse itself only mutates a string, so the framework takes that payload list and sends it at every probeable parameter, each payload carrying a canary unique to that one input. That is what lets a callback say which parameter called out rather than only that the host did. Nuclei DAST is the second detector, running ProjectDiscovery's stock templates, and it never sees your webhook. SSRFmap is the exploitation stage and only makes sense once one of the two has found something.

Nuclei can be configured to emit a result for every request including non-matches, annotated as such. If whatever reads that output ignores the annotation, every non-match becomes a finding. During this project that produced 53 fabricated high-severity findings in one run.

The other half of the trap is a weak matcher. An open-redirect check satisfied by the mere presence of a redirect will fire on every ordinary redirect on the site. When a scanner reports many identical high-severity findings across unrelated vectors, doubt the matcher: real vulnerabilities are not evenly distributed.

[Go deeper](../../lessons/urlRedirectSsrfTools.md)

### How do I confirm each of the two findings?

For a redirect, send the request with redirect following turned off and read the Location header. Following redirects automatically hides exactly the thing you are trying to see. The destination has to be a different origin to count, and the severity comes from where the parameter is used, especially if a login or OAuth flow decides where to send the user with it.

For SSRF, the proof is a request arriving at infrastructure you control, from the target. Use a unique hostname per vector, and record the source address and timestamp. A DNS lookup alone is weaker evidence than a full HTTP request, so say which one you observed rather than describing both as the same thing.

Most SSRF is blind, so an unreachable collector turns every case into a silent clean. Test that the collector is reachable before you conclude a target is not vulnerable.

[Go deeper](../../lessons/urlRedirectSsrfValidation.md)
