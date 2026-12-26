---
title: A workflow inside a workflow
type: concept
summary: How a Wildcard or URL workflow opens from a parent target.
---

## What it is

A nested workflow lets you promote assets discovered inside a broader target directly into their own child targets without leaving the methodology tree:

- From a **Company** target (`Northwind Group`), open a **Wildcard workflow** for each verified root domain (`*.northwind.example`) or a **URL workflow** for each live on-prem web server (`https://portal.northwind.example`).
- From a **Wildcard** target (`*.northwind.example`), open a **URL workflow** for each high-ROI live web server (`https://app.northwind.example`).

## Why it matters

Real engagements move down a funnel: one company owns ten root domains, each root domain has dozens of live servers, and each server deserves its own isolated URL crawl, auth flows, endpoints, and attack vectors. Keeping those child targets linked to their parent gives you full traceability while keeping each child's scans, scope rules, and sessions cleanly separated.

## How it works in the app

### Promoting assets into child targets

1. Open a nested workflow handoff step (**Wildcard workflow** or **URL workflow**) inside a Company or Wildcard target.
2. The step lists eligible discovered assets (verified root domains or live web servers) alongside any child targets already created.
3. Click **Add** (or **Open**) on an asset:
   - If a matching target already exists in the workspace, Ars0n Framework **reuses the existing target** instead of creating a duplicate.
   - If the parent target is **restricted** (`visibility = restricted`), every child target created from inside it automatically stays **restricted** and inherits the parent's collaborator list so access is never accidentally widened.
   - If your custom workflow configured a specific custom child workflow in the **Uses** setting, new child targets inherit that custom workflow automatically.

### Navigating up and down the tree

- **Rail path breadcrumb:** Whenever you work inside a child target, the top of the left rail shows the full ancestry path (for example `Northwind Group > *.northwind.example > https://app.northwind.example`). Click any parent segment to jump straight back to that parent step.
- **Browser Back button:** Every target view includes `?t=<target-id>` in the URL, so pressing your browser's **Back** button steps cleanly back up through child and parent targets.
- **Target switcher:** Child targets appear indented under their parent target in the top-bar target switcher dropdown.
- **Deleting a parent keeps children:** If you ever delete a parent Company or Wildcard target, its child targets stay intact as top-level targets (`parent_id` becomes `NULL`) so none of their scan data is lost.
- **Portable `.rs0n` exports:** Exporting and re-importing parent and child targets preserves their parent-child links automatically.

## Related pages

- [How workflows work](./how-workflows-work.md)
- [Build your own workflow](./build-your-own-workflow.md)
- [Company: Wildcard workflow](./company/wildcard-workflow.md)
- [Wildcard: URL workflow](./wildcard/url-workflow.md)
