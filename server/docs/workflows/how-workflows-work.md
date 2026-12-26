---
title: How workflows work
type: concept
summary: Steps, steps inside steps, and what unlocks the next one.
---

## What it is

A workflow in Ars0n Framework v2 is a tree of methodology steps tailored to a target type (**Company**, **Wildcard**, or **URL**). Each step groups the tools that answer one hunting question, declares what data it needs from earlier steps, and feeds the steps underneath or after it.

## Why it matters

Bug bounty recon and web testing are not flat lists of independent tools. You cannot port-scan network ranges until you have network ranges, you cannot crawl live web servers until you have probed subdomains, and you cannot fuzz hidden parameters until you have validated endpoints. Organizing steps as a tree with explicit dependencies shows what is ready right now and why a later step is waiting.

## How it works in the app

### Parent steps, child steps, and dotted numbering

![Workflows catalog showing Company, Wildcard, and URL workflows alongside custom and upcoming workflows](../images/workflows-tree.png)

- Top-level stages are numbered `1`, `2`, `3`, and so on.
- Steps that depend directly on a parent stage appear nested underneath it with dotted numbers (`1.1`, `1.2`, `1.1.1`) and tree guide lines in the left rail.
- Long branches can fold in the left rail so large workflows (such as the 24-step URL workflow) stay easy to scan.
- Step numbers are computed dynamically from the workflow tree. If you reorder or hide steps in a custom workflow, every number updates automatically everywhere in the UI and in the Help panel.

### Prerequisite locks and live unlock notices

- Each step checks whether the target already has the data its tools need (for example verified network ranges, consolidated root domains, live web servers, or consolidated attack vectors).
- If a prerequisite is missing, the step displays a **locked-step panel** listing exactly what data is missing and offering direct links to the earlier steps that produce it.
- Locks are **fail-open** by design: if you already know what you are doing or want to inspect configuration early, click **Show the tools anyway** to open the step for the current visit.
- When a running scan finishes and supplies missing prerequisite data, newly ready steps unlock automatically and a green banner notifies you that they are ready.

### Overview and step help

- Every target starts with an **Overview** pane showing workflow progress and next suggested actions.
- Clicking **Help** in any step header (or `?` in the top bar) opens the right Help panel for that step, listing its purpose, tools, known problems, and deep-dive methodology lessons.

## Related pages

- [A workflow inside a workflow](./a-workflow-inside-a-workflow.md)
- [Build your own workflow](./build-your-own-workflow.md)
- [Which workflow do I need?](../start/which-workflow-do-i-need.md)
- [A tour of the app](../start/a-tour-of-the-app.md)
