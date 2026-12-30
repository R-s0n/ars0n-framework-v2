---
title: From a login page to a ranked list of inputs
type: tutorial
summary: The URL workflow up to the point where you start attacking.
---

## What you will have at the end

You will take a single web application (`https://app.northwind.example`), capture an authenticated manual crawl, record a replayable login, measure WAF and rate-limit behavior, discover archive and live endpoints plus hidden parameters, and produce a consolidated, ranked list of attack vectors ready for focused testing.

## Before you start

- Have an active **URL** target (for example `https://app.northwind.example`).
- Install and pair the Chrome extension. See [Install and pair the browser extension](../guides/install-and-pair-the-browser-extension.md).
- Have a test account you own on the target application.

## Step by step

1. Open **Starting point** on `https://app.northwind.example`.
   Click **Results** on **Manual crawling**, open **Hosts**, and add a rule for every path that must not be touched, such as `!/logout`.
2. In the Chrome extension, click **Start recording** (toggle **Deep Capture** on if you want full response bodies) and click through the real user flows of the application. Click **Stop recording** when done.
   Then look at **Hosts** in the results again. A host that only the scripts call, such as `api.northwind.example`, waits under **Found, not in scope yet**. Click **Allow** if your program covers it.
3. Still in **Starting point**, configure and run **Routing and WAF probe** (preview with dry-run first if you want to inspect the exact requests). Note any WAF vendor, blocking rules, and safe request rate.
4. Open **Authentication** and record a clean login sequence with the extension (**Record Auth Flow**). Open the flow in **Record auth flows** and click **Replay** once to confirm that it produces a session, then click **Save as session**. If the app uses short-lived JWTs or OAuth tokens, add a session keeper. See [Record a login](../guides/record-a-login.md) and [Keep a session alive](../guides/keep-a-session-alive.md).
5. Open **Archive and JavaScript mining** and run **waybackurls**, **GAU**, and **LinkFinder** to uncover legacy endpoints and API routes referenced inside JavaScript bundles.
6. Open **Live target crawling** and run **Katana** and **GoSpider** (using your captured session headers and safe rate limits) to map live routes.
7. Open **Target URL endpoints**.
   Click **Consolidate** to merge manual crawl traffic, archives, JavaScript routes, and live crawl URLs into one deduplicated endpoint inventory, then run **Endpoint investigation** to verify which endpoints respond and inspect their status, auth behavior, and methods.
8. Open **Hidden vectors: chunking** (**Arjun**, **x8**) and **Hidden vectors: brute force** (**FFUF**) to uncover undocumented query, body, and header parameters or hidden paths on high-value endpoints.
9. Open **Consolidate attack vectors** and run **Consolidate**, followed by **Reflection probe** to mark which inputs echo harmless markers back into responses.

## Check your result

- **Target URL endpoints** shows validated endpoints grouped by path template and method.
- **Consolidate attack vectors** presents a ranked inventory of insertion points (query params, JSON fields, path segments, headers, cookies) paired with reflection signals and recommended attack classes.
- Downstream attack steps (**Cross-site scripting**, **SQL and NoSQL injection**, **Server-side request forgery**, and the rest) are unlocked and pre-seeded with real vectors.

## What to try next

- [Find an access control bug with two accounts](./find-an-access-control-bug-with-two-accounts.md)
- [Sort findings](../guides/sort-findings.md)
- [Replay and change a request](../guides/replay-and-change-a-request.md)
