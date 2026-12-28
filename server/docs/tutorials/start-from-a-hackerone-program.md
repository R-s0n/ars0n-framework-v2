---
title: Start from a HackerOne program
type: tutorial
summary: Import the scope and choose the first target.
---

## What you will have at the end

You will pull a HackerOne program's structured scope into Ars0n Framework v2, create Wildcard and URL targets with out-of-scope exclusions already recorded, configure the program's attribution header and rate limits, and pick your best first target.

## Before you start

- Sign in to Ars0n Framework v2.
- Read the HackerOne program's policy page for required headers (for example `X-HackerOne-Research: your-handle`), rate limits, and testing restrictions.
- Either download the program's scope CSV from HackerOne, or have your HackerOne API username and token ready. You type them in the import window.

## Step by step

1. Open **Settings > Custom HTTP** and add any attribution header or custom user agent required by the program policy, then save.
2. Open **Settings > Rate limits** and lower the per-second request limits for active tools (`httpx`, `katana`, `ffuf`, `nuclei`) if the program specifies a traffic cap.
3. Open **Scope targets** and start the HackerOne import (either enter the program handle via API or upload the downloaded `.csv` file). See [Import a scope from HackerOne or a CSV file](../guides/import-a-scope-from-hackerone-or-a-csv-file.md).
4. Review the preview table:
   - Select the eligible Wildcard (`*.northwind.example`) and URL (`https://app.northwind.example`) items you want to work on.
   - Read **Not imported**. It names the scope rule for each host that is out of scope, and what no rule can hold.
   - Confirm the import.
5. Open the target switcher and pick where to start:
   - **Pick a Wildcard first** when the program has a wide wildcard scope and you want to discover lesser-tested subdomains (staging, internal tools, secondary APIs).
   - **Pick a specific URL first** when the program focuses on one main SaaS application where business logic and access control bugs pay highest.
6. Before you start a scan, open **Scope rules** in the menu of the target in **Scope targets**. Check the rules, and add one for every path that the program forbids, for example `!/billing`. A URL target covers its own host. See [What a URL target covers](../guides/set-scope-rules.md#what-a-url-target-covers) for the other hosts of its domain.

## Check your result

- All selected targets appear in the target switcher with clean target types.
- Program attribution headers and rate limits are active before the first packet goes out.
- You are positioned on either **Subdomain scraping** (for a Wildcard) or **Starting point** (for a URL).

## What to try next

- [From one wildcard to live web servers](./from-one-wildcard-to-live-web-servers.md)
- [Scan many targets at once](../guides/scan-many-targets-at-once.md)
- [Set scope rules](../guides/set-scope-rules.md)
