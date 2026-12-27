---
title: URL workflow
type: step
summary: Work each server you picked in its own URL workflow.
---

## What this step is for

Promote the highest-ROI live web servers discovered inside your Wildcard target into dedicated child **URL** targets (`https://app.northwind.example`) so you can crawl, authenticate, map endpoints, and inspect each application deeply.

## What it needs

Live web servers discovered by **httpx** in [Consolidate and probe, round 1](./consolidate-round-1.md) (or later rounds) and ideally scored with metadata and screenshots in [Decision point](./decision-point.md).

## Do this

1. Review the live web servers from your Wildcard target (sorted by ROI score if you ran **Decision point**).
2. Pick the web applications or APIs worth manual inspection (such as authenticated apps, custom portals, or developer APIs rather than static marketing sites).
3. Click **Add** (or **Open**) next to a live server to create or open its child URL target (for example `https://app.northwind.example`).
   - If that URL target already exists, Ars0n Framework reuses it instead of creating a duplicate.
   - If the parent Wildcard target is **restricted**, the new child URL target automatically stays **restricted** with the same collaborators.
4. Click the child URL target to open its URL workflow. Use the clickable parent path at the top of the left rail (or your browser Back button) to return to the Wildcard target at any time.

## What good looks like

A focused set of high-ROI web servers is promoted into child URL targets indented under `*.northwind.example` in the target switcher, ready for structured application review.

## The tools

This step is a built-in workflow handoff rather than a standalone scanner. Each promoted host opens a full URL workflow starting at [Starting point](../url/starting-point.md).

## What comes next

- [Starting point](../url/starting-point.md): Record a manual crawl and measure routing and WAF behavior on the promoted web server.
- [Nuclei scanning](./nuclei.md): Run template checks across the remaining live web servers of the Wildcard target.
