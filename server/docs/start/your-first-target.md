---
title: Your first target
type: tutorial
summary: Add a target, run one scan, read the results. Everything on one page.
---

## What you will have at the end

You will have one active Wildcard target (`*.northwind.example`), a completed passive subdomain scan, a consolidated subdomain list, and a table of live web servers you can filter and export.

## Before you start

- Ars0n Framework v2 is installed and running (`node scripts/doctor.mjs` reports zero failures).
- You have created your admin account at `/setup` and signed in.
- You have written authorization to test your real target (use your own authorized domain instead of `northwind.example`). See [Test only what you may](./test-only-what-you-may.md).

## Step by step

1. Open the target switcher in the top bar and click **Add scope target**.
2. Click the **Wildcard** card, type `*.northwind.example` (replacing it with your authorized wildcard domain), and click **Add scope target**.
   The workspace opens on the Wildcard workflow and the left rail lists each step.
3. Click **Subdomain scraping** in the left rail.
   You see cards for **Passive OSINT**, **Assetfinder**, **GAU**, **CTL**, and **Subfinder**. None of these send active attack traffic to the target.
4. Click **Scan** on **Subfinder** (and optionally **CTL** and **Passive OSINT**).
   Each card switches to a running indicator and **Activity** in the top bar tracks progress. Wait until the card shows **Completed** with a count of discovered subdomains.
5. Click **Consolidate and probe, round 1** in the left rail.
   On the **Consolidate and probe** card, click **Consolidate** to merge every subdomain found so far into one list without duplicates.
6. On the same card, click **Probe** next to **httpx**.
   **httpx** checks which consolidated subdomains answer over HTTP or HTTPS, recording status codes, page titles, content lengths, and technologies.
7. When **httpx** finishes, click **Live web servers** next to it.
   Filter by status code (for example `200` or `403`), sort by title or technology, and copy or export the rows you want to inspect.

## Check your result

- The **Subfinder** card shows a completed run and a non-zero subdomain count (or `0` if the domain is brand new).
- **Unique subdomains** on the **Consolidate and probe** card lists the merged subdomains of `*.northwind.example`.
- The **Live web servers** window displays live URLs with HTTP status codes, titles, and server headers.
- Downstream steps such as **Decision point** and **URL workflow** unlock in the left rail with a green notice.

## What to try next

- [A tour of the app](./a-tour-of-the-app.md)
- [From one wildcard to live web servers](../tutorials/from-one-wildcard-to-live-web-servers.md)
- [Scan a wildcard automatically](../guides/scan-a-wildcard-automatically.md)
