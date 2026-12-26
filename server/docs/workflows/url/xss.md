---
title: Cross-site scripting
type: step
summary: Inputs that run your script in the browser.
---

## What this step is for

Find inputs that let you run your own script in a user's browser. Each tool's Configure picks which vectors it runs on.

## What it needs

Consolidated attack vectors from [Consolidate attack vectors](./attack-vectors.md).

## Do this

1. Review the requirements and configure any needed options on the cards in **Cross-site scripting**.
2. Start the tools (**Dalfox**, **domdig**, **xssFuzz**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [Dalfox](../../tools/dalfox.md): Parameter analysis and XSS scanning.
- [domdig](../../tools/domdig.md): DOM XSS in a headless Chromium.
- [xssFuzz](../../tools/xssfuzz.md): Context-aware XSS payload fuzzing.

## What comes next

Review your findings in **Notes**, export reports, or continue with the remaining steps in the rail.

## Questions

### What am I actually looking for, and why is a reflected payload not yet a finding?

Cross-site scripting is the ability to run your JavaScript in someone else's browser session on the target's origin. The most common mistake is treating an echo as a finding: seeing your payload come back in the response proves the application reflects input, not that a browser will execute it.

What makes it a vulnerability is context. The same string is inert inside an attribute value, inside a JavaScript string literal, inside a comment, or when the characters that matter have been encoded. Your input has to land somewhere the browser parses as code, with the syntax-breaking characters surviving intact.

The three shapes matter for impact. Reflected travels in the request and needs a delivery mechanism. Stored is written to the server and served to whoever loads the page, so it needs no delivery and is worth more. DOM-based happens entirely in the browser, can live after the URL fragment, and may never reach the server at all.

[Go deeper](../../lessons/urlXssMethodology.md)

### How do Dalfox, DOMDig, and xssFuzz differ, and how do I read their findings?

They answer three different questions. Dalfox sends payloads, works out where they land and what context surrounds them, and reports a verified finding when the payload escapes that context. DOMDig drives a real Chromium browser and is the only one of the three that can find DOM-based XSS. xssFuzz checks whether the payload string appears in the response, which is a plain substring test with no understanding of context at all.

Read the Dalfox finding type rather than the severity. Verified means a payload was sent and appeared to escape its context. An analysis finding is static reasoning with no payload fired, so treat it as a lead to test by hand.

There is one exception that outranks everything: when the detection method is out-of-band, something in the target genuinely called back to your collector. That is not a reflection heuristic, that is real execution.

[Go deeper](../../lessons/urlXssTools.md)

### How do I confirm an XSS finding, and when does zero findings mean nothing was tested?

Reproduce the exact request first, unchanged. Then load it in a real browser rather than a command-line client, because execution is a browser behaviour and curl will happily show you a payload no browser would run. Confirm the characters that matter were not encoded, then reduce the payload to the smallest thing that still fires.

These scanners abort when their session marker stops matching, and the abort is recorded in the run metadata rather than in the findings. The visible result is a completed scan with zero findings. During this project that produced 53 vectors reported as free of XSS against an application that documents four separate XSS vulnerabilities.

A rejected command line does the same thing: the tool prints a usage message and exits without sending a single request. In both cases the warning sign is speed. A scan that finished far faster than the work should have taken tested less than you think.

[Go deeper](../../lessons/urlXssValidation.md)
