---
title: New and gone
type: concept
summary: How Ars0n Framework tracks fresh scans, tags new, back and gone assets, and keeps your history.
---

## Fresh pictures, kept history

A target's attack surface changes over time. New subdomains and servers appear, and older ones are retired. Ars0n Framework keeps every consolidated list up to date with what the newest finished runs found while preserving everything older in the target's history.

Four asset lists record history automatically:

- **Network ranges** (Company targets): saved when you run **Consolidate** in [ASN and network ranges](./company/network-ranges.md).
- **Root domains** (Company targets): saved when you run **Consolidate** in [Consolidate root domains](./company/consolidate-root-domains.md).
- **Subdomains** (Wildcard targets): saved when you run **Consolidate** in [Consolidate and probe, round 1](./wildcard/consolidate-round-1.md), [round 2](./wildcard/consolidate-round-2.md), or [round 3](./wildcard/consolidate-round-3.md).
- **Web servers** (Company and Wildcard targets): saved when an IP/port scan finishes, an httpx probe finishes, or a custom tool adds live web servers.

Only finished runs (`success` or `completed`, plus `partial` for custom tools) replace a tool's contribution. A scan that fails (`error`) or is stopped (`cancelled`) never removes anything from the current list.

## What counts as one scan

One testing session often includes several scans and merges. For example, a Wildcard workflow consolidates three times across scraping, brute force and JavaScript discovery. Everything you run with less than 8 hours in between belongs to one session, and a session counts as one scan.

The framework compares your newest session with the one before it.

- **Your first scan is the starting point.** Nothing in it is marked. Changes appear from the next session on. An empty scan before the first find doesn't count as a starting point.
- Running tools again in the same session keeps the **New** and **Back** marks. The next session starts a new comparison.
- The chain of compared snapshots is what appears as **scans** in the asset list and in the **What changed over time** chart on Overview.

## The three tags

Every tracked item gets one of three tags when compared against the previous scan:

- **New**: present now, and never seen in any snapshot up to the compared scan.
- **Back**: present now, missing in the compared scan, but seen in an earlier scan (or removed by hand earlier and discovered again by a tool).
- **Gone**: not present in the newest finished runs, but present in earlier snapshots. Items removed by hand with Trim are closed with their removal date and do not appear under **Gone**; if a tool discovers them again later, they come back tagged **Back**.

## Where to see what changed

- **Scan finished pop-up**: whenever a tool finds new or returned items (for example `pay-beta.northwind.example`), a pop-up appears with the names and a **Show in the list** link. It stays on screen until you dismiss it or follow the link.
- **Lesson page**: lessons finished more than 24 hours ago show a reminder and a visible **Run again** button on each stale step. Once tools run again, one line above the steps says what is new since the last scan, with **Show** to open the names. Each tool row shows its new count (or `Nothing new`), and a footer links to the history and the next lesson.
- **Key metrics row**: the number above every lesson says how many are new or back. See [Key metrics](./how-workflows-work.md#key-metrics).
- **Asset list window**: open the list from **Unique subdomains** on Wildcard consolidate steps, or from **Network ranges**, **Web servers**, and **Root domains** on Company steps. Switch between **There now**, **New or back**, and **Gone** (split into **Since the last scan** and **Earlier**), inspect the last 6 scans per row, expand any row for its full timeline, or copy and export as CSV or JSON.
- **Overview**: new web servers or root domains that are not finished yet are listed at the top of Overview, and **What changed over time** plots every scan below the lessons list.
- **Nested targets**: newly discovered root domains and web servers sort to the top of their workflow list with their tag. Gone targets move into a closed **Not there any more** group at the bottom and no longer count toward your target percentage, while their URL or Wildcard workflow, notes and results stay intact and openable.
