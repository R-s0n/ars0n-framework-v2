---
title: Starting point
type: step
summary: Crawl by hand, replay requests, then probe.
---

## What this step is for

Record the app while you use it, replay and change its requests, then probe its routing and WAF.

## What it needs

A URL scope target (for example `https://app.northwind.example`). No prior step is required to open this step.

## Do this

1. Review the requirements and configure any needed options on the cards in **Starting point**.
2. Start the tools (**Manual crawling**, **Replay requests**, **Routing and WAF probe**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

After the crawl, open **Results** on **Manual crawling** and choose **Hosts**. A page that you opened put its host in scope. A host that only the scripts called, often the API, waits until you allow it.

Then click **Open requests** on **Replay requests**. Every recorded request is there: pick one, change one thing, send it and compare the answers.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [Manual crawling](../../guides/record-a-manual-crawl.md): Browse the target yourself while the extension records requests.
- [Replay requests](../../guides/replay-and-change-a-request.md): Every recorded request: change it, send it and read the answer.
- [Routing and WAF probe](../../tools/routing-and-waf-probe.md): Measures blocking and safe request rates before any tool runs.

## What comes next

- [HTTP request flows](./request-flows.md): Find the requests that belong together, then build your own flows to test the logic of the app.
- [Target URL endpoints](./endpoints.md): Merge every endpoint found so far and check which ones are real.

## Questions

### What stage of the methodology are we at, and why do we start URL testing by crawling the app manually?

We've moved from the recon phases (finding domains, subdomains, and live web servers) into the URL phase, where we focus on a single chosen application and map everything it does before testing it for bugs. Manual crawling is the very first step: you use the application the way a real user would, by hand.

The goal is to build a model - in your head and in your notes - of how the app works: its pages, features, user roles, and the requests the browser sends behind the scenes. Automated tools are powerful but they don't understand business logic; you do. Time spent here is what separates hunters who find high-impact bugs from those who only find what a scanner reports.

Practically, you browse the target through an intercepting proxy (like Caido or Burp Suite) so every request and response is captured. This 'walk-through' fills your proxy history, seeds the automated crawlers with real (and authenticated) traffic, and reveals features that spidering tools would never reach on their own - multi-step flows, anything behind a login, and JavaScript-driven actions.

[Go deeper](../../lessons/urlManualCrawlingMethodology.md)

### How do I use an intercepting proxy (Caido or Burp Suite) to explore and capture the application?

An intercepting proxy sits between your browser and the target. Your browser is configured to send traffic through the proxy (e.g., 127.0.0.1:8080), and the proxy records every request/response pair. Because HTTPS is encrypted, you install the proxy's CA certificate in your browser once so it can read and log the traffic.

With the proxy running, simply use the app: sign up, log in, change settings, upload a file, run a search, make a test purchase, open every menu. Each action generates requests that land in the proxy's HTTP history and sitemap - the exact API calls, parameters, headers, cookies, and tokens the application relies on.

As you go, send interesting requests to the Replay/Repeater tool so you can modify and resend them without clicking through the UI again. Note the authentication material (session cookies, Bearer tokens); you'll reuse it so your automated scans run as a logged-in user, which dramatically expands the reachable attack surface.

The Ars0n Framework complements this: it can install a browser extension and capture your manual crawl, feeding those real requests and discovered endpoints into the rest of the URL workflow - so the automated tools build on top of your human exploration instead of starting blind.

[Go deeper](../../lessons/urlManualCrawlingProxy.md)

### What should I look for and document while manually crawling, as a complete beginner?

Map the features and roles first: what can an anonymous visitor do, a normal user, and an admin? Note anywhere the app makes a trust decision (who can see, do, or change what). Broken access control and IDOR - among the most common and valuable bugs - hide exactly at these boundaries.

Catalog the objects the app manipulates: user IDs, order numbers, document IDs, account numbers, API keys. Anywhere you see a number or ID in a URL or request body, ask 'what happens if I change it to someone else's?' Write these down; they become your test cases.

Watch the proxy history for the 'plumbing': API base paths (like /api/v1/...), authentication flows (login, password reset, OAuth redirects), file uploads, and any request that reflects your input back into the page. These are the mechanisms you'll later attack with the automated tools and manual payloads.

Keep short notes as you go - a running list of interesting endpoints, parameters, and 'that felt weird' moments. This document is the bridge from recon to actual hunting; every later step (endpoint discovery, brute forcing, parameter enumeration, threat modeling) builds on the understanding you capture here.

[Go deeper](../../lessons/urlManualCrawlingMapping.md)

### I have never used a repeater. What is Replay Requests for, and what do request versions give me?

A repeater is not a scanner and knows nothing about vulnerabilities. It is a text editor for one HTTP request with a send button next to it: pick a recorded request, its exact bytes appear, change something, press replay, and the raw response comes back beside it. The discipline is to change one thing at a time, because that is what produces evidence with a single stateable cause.

Byte exactness is the other half. Nothing reformats the request, re-orders headers, pretty-prints the body or trims whitespace, since a tool that tidies your payload changes what the target receives.

In most repeaters an edit destroys the previous text. Here the original the target answered is kept immutably and every edit is saved as a version that records what it was edited from, so you can hold the clean baseline, the one with the identifier swapped, and the one carrying the payload all at once, and come back to any of them tomorrow. Versions are written when the bytes differ and at the moments an edit would otherwise be lost: on replay, on switching away, after an idle pause, and on close.

[Go deeper](../../lessons/urlRequestFlowsRepeater.md)
