---
title: URL workflow
type: step
summary: Work the servers you picked, each in its own URL workflow.
---

## What this step is for

Promote live on-prem web servers discovered inside your Company target into dedicated child **URL** targets so you can run deep manual crawling, authentication recording, endpoint mapping, and active vulnerability testing on each application separately.

## What it needs

Live web servers discovered in [Live web servers (on-prem)](./live-web-servers.md) for the active Company target (for example `Northwind Group`).

## Do this

1. Review the list of live on-prem web servers discovered for your Company target.
2. Pick the web applications or APIs that look most promising for deep manual testing (such as portals, login pages, admin panels, or custom APIs).
3. Click **Add** (or **Open**) next to a server to create or open its child URL target (for example `https://portal.northwind.example`).
   - If that URL target already exists, Ars0n Framework reuses it instead of creating a duplicate.
   - If the parent Company target is **restricted**, the new child URL target automatically stays **restricted** with the same collaborators.
4. Click the child URL target to jump directly into its URL workflow. Use the clickable parent path at the top of the left rail (or your browser Back button) to return to the Company target at any time.

## What good looks like

Only the high-value web servers worth manual and authenticated testing are promoted into child URL targets, keeping your target switcher clean and focused while every child keeps its link back to the Company target.

## The tools

This step is a built-in workflow handoff rather than a standalone scanner. Each promoted host opens a full URL workflow starting at [Starting point](../url/starting-point.md).

## What comes next

- [Starting point](../url/starting-point.md): Crawl the promoted web server by hand and profile its routing and WAF.
- [Full attack surface](./attack-surface.md): Consolidate everything discovered across the Company target into one inventory.
