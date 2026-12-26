---
title: Which workflow do I need?
type: concept
summary: Company, Wildcard or URL, and when to go from one to the next.
---

## What it is

Ars0n Framework v2 organizes hunting into three built-in workflows, matching the three kinds of scope you get from a bug bounty program or penetration test: **Company**, **Wildcard**, and **URL**.

| Target type | Example input | Start here when... | Main output |
| --- | --- | --- | --- |
| **Company** | `Northwind Group` | The program scope covers "all assets owned by the company" or multiple acquisitions. | ASNs, IP ranges, on-prem web servers, root domains, cloud buckets/apps, and a unified attack surface. |
| **Wildcard** | `*.northwind.example` | The program gives you one or more wildcard domains (`*.example.com`). | Deduplicated subdomains, live web servers, screenshots, metadata, and ROI-ranked targets. |
| **URL** | `https://app.northwind.example` | You already have a specific web app or API to test deeply. | Manual crawl corpus, recorded logins, consolidated endpoints, ranked attack vectors, active scan findings, and STRIDE threats. |

## Why it matters

Starting in the wrong workflow wastes hours:

- Running Company ASN recon when the program only allows `https://app.northwind.example` discovers assets you are not allowed to touch.
- Diving straight into deep URL fuzzing on the first subdomain you see on a `*.northwind.example` scope can trap you on a heavily hardened marketing site while forgotten staging or API hosts sit untested.

Pick the workflow that matches the widest asset you are authorized to test, then step down as you narrow your focus.

## How it works in the app

Each broader workflow hands off directly into the narrower ones without losing context:

1. **Company -> Wildcard:** After running **Consolidate root domains** in a Company target, open the **Wildcard workflow** step directly inside that Company target to promote approved root domains into child Wildcard targets.
2. **Company -> URL:** After discovering live on-prem web servers in a Company target, open the **URL workflow** step to promote selected live hosts directly into child URL targets.
3. **Wildcard -> URL:** After three rounds of subdomain consolidation, probing, and **Decision point** ROI scoring in a Wildcard target, open the **URL workflow** step to promote the highest-ROI live web servers into child URL targets.

Child targets keep a link back to their parent target, inherit `restricted` visibility when created under a restricted parent, and show a clickable path at the top of the left rail so you can jump up and down the tree cleanly.

You can also clone any of the three base workflows into your own custom workflow under **Workflows** if you want to reorder steps or remove ones you do not need.

## Related pages

- [How workflows work](../workflows/how-workflows-work.md)
- [A workflow inside a workflow](../workflows/a-workflow-inside-a-workflow.md)
- [Build your own workflow](../workflows/build-your-own-workflow.md)
- [Add a scope target](../guides/add-a-scope-target.md)
