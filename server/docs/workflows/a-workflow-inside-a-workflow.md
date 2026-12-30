---
title: A workflow inside a workflow
type: concept
summary: How whole workflows nest over child targets or inside another custom workflow up to five levels deep.
---

## What it is

A nested workflow places a complete workflow inside a single lesson of a parent workflow. Ars0n Framework v2 supports two kinds of nesting:

1. **Built-in target handoffs (over child targets):**
   - From a **Company** target (`Northwind Group`), open a **Wildcard workflow** for each verified root domain (`*.northwind.example`) or a **URL workflow** for each live on-prem web server (`https://203.0.113.10`).
   - From a **Wildcard** target (`*.northwind.example`), open a **URL workflow** for each live web server (`https://app.northwind.example`).
2. **Custom workflows inside custom workflows (over lessons on the same target):**
   - Place any custom workflow of the same target type (for example `Token checks` inside `Auth deep dive` inside `Northwind URL`) as one lesson of another workflow.
   - Because built-in lessons keep their step keys and custom manual lessons are keyed by their workflow, finishing a shared small workflow counts everywhere it is used on that target.

## Why it matters

Real engagements move both down a target funnel (Company to Wildcard to URL) and through reusable testing playbooks (such as a focused token-testing workflow reused across multiple URL methodologies). Keeping nested workflows visible as stacked card boxes in the sidebar and Overview makes complex work easy to follow without losing your place.

## How it works in the app

### Stacked workflow boxes in the sidebar

- Every nested workflow appears in the left rail as a raised stacked box showing a layers icon, how many targets or lessons are inside it, its percentage, and a separate chevron toggle button.
- Clicking the workflow name opens its page; clicking the chevron expands or collapses its contents without navigating away.
- For built-in target handoffs, the expanded box shows up to 5 targets (started ones first), each with its own ring, lessons done, percentage, and chevron to lazy-load that target's lessons, followed by a row such as `8 more web servers` that opens the full list.
- For custom workflows nested on the same target, expanding the box shows its lessons directly and links to multi-segment addresses such as `#/url/auth-deep-dive/token-checks/check-jwt?t=<target-id>`.

### Working through child targets

1. Open a built-in nested workflow page (**Wildcard workflow** or **URL workflow**) inside a Company or Wildcard target.
2. Each row shows the target name, known counts, next open lesson (for example `Next: Authentication`), progress bar, percentage, and **Start**, **Continue**, or **Review**.
3. Clicking **Start** adds the target if it is not one yet (reusing any existing accessible target instead of duplicating) and opens it immediately:
   - If the parent target is **restricted**, every new child target automatically stays **restricted** and inherits the parent's collaborator list.
   - If your custom workflow selected a specific child workflow in **Uses**, new child targets inherit it automatically.
4. Use **Leave out** (on one row or several selected rows at once) to exclude an out-of-scope or low-priority discovered target from the nested workflow's percentage. Use **Bring back** at any time to count it again.

### Depth limit and safety rules

- Nesting is capped at **5 workflow levels** total, counting built-in target handoffs. For example: `Northwind Group` (Company, level 1) -> `*.northwind.example` (Wildcard, level 2) -> `https://app.northwind.example` (URL, level 3) -> `Auth deep dive` (level 4) -> `Token checks` (level 5).
- The server enforces the 5-level limit and rejects cycles (direct or across multiple workflows) inside a locked transaction whenever a workflow is saved, imported, or assigned to a target. If editing a small workflow would push a parent workflow past 5 levels, the save is refused and names the parent workflow that would exceed the limit.
- One workflow can hold up to 500 lessons, counting the lessons of every custom workflow inside it, once for each time it is used. A save or an import that goes past that is refused.
- A workflow that is used inside another workflow cannot be deleted (`409 Conflict` listing the parent workflow names) until those references are removed.
- Deleting a parent target keeps its child targets intact as top-level targets, and `.rs0n` exports preserve parent-child links and step marks.

## Related pages

- [How workflows work](./how-workflows-work.md)
- [Build your own workflow](./build-your-own-workflow.md)
- [Company: Wildcard workflow](./company/wildcard-workflow.md)
- [Wildcard: URL workflow](./wildcard/url-workflow.md)
