---
title: A tour of the app
type: concept
summary: The top bar, the step tree, results windows, Activity and Notes.
---

## What it is

Ars0n Framework v2 puts your targets, methodology steps, live scan progress, notes, knowledge base, and offline docs inside one workspace so you never lose track of where you are in a hunt.

## Why it matters

When you are juggling multiple wildcards, child URL targets, background scans, and manual testing notes, switching between terminal windows breaks focus. Knowing where each panel lives makes moving between recon, triage, and deep URL testing automatic.

## How it works in the app

### Top bar

- **Target switcher:** Pick any Company, Wildcard, or URL target. Child targets appear indented under their parent target, with a quick filter box and a link to **Scope targets** and **Add scope target**.
- **Workspace:** The active target's workflow steps, tool cards, and overview.
- **Workflows:** View the three built-in workflows, clone them into custom workflows, edit step order, or import and export workflow JSON files.
- **Global scans:** Run **Wildfire** or **Slowburn** across multiple Wildcard targets at once and review aggregated Nuclei findings.
- **Knowledge base:** Browse and search the vendored bug bounty methodology articles, checklists, and example report analyses.
- **Docs:** Open the offline documentation and search with `Ctrl K` (or `Cmd K` on macOS).
- **Right controls:** Open **AI mode** (see what an assistant is doing), **Activity** (live and recent scans), **Notes** (per-target Markdown notes), **Tools** (Burp URL populator and OpenAPI parser), **Help** (`?` button to toggle the right-hand Help panel), **Settings**, and your **Account** menu (**Account security**, **Team and audit log** for admins, and sign out).

### Left step tree (workflow rail)

- Displays every step in the active target's workflow as a parent-child tree with dotted numbers (`1`, `1.1`, `1.1.1`).
- Shows a clickable **rail path** at the top whenever you open a child Wildcard or URL target from inside a parent Company or Wildcard target.
- Marks locked steps (missing prerequisite data) clearly while letting you inspect what unlocks them or open them anyway.
- Includes a quick step filter at the top so you can jump straight to any step by name.

### Main pane and right Help panel

![Ars0n Framework workspace on a Wildcard target showing the parent path, step tree, and tool cards](../images/tour-workspace.png)

- **Key metrics:** The row of numbers above every step shows what you have so far. See [Key metrics](../workflows/how-workflows-work.md#key-metrics).
- **Step header:** Shows the step title, parent context, and a **Help** / **Hide help** button.
- **Tool cards:** Each card shows its status, latest run timestamp, result count, a **Configure** button (when options exist), a `?` button that opens that exact tool's doc in the Help panel, a button that starts it (**Scan**, **Probe** or **Capture**), **Cancel** while it runs, and **Results**.
- **Failed-scan fixes:** Whenever a scan fails, its run strip displays a **How to fix it** button that opens the Help panel straight to **Problems** with the matching fix.
- **Right Help panel (432 px):** Stays open across steps with **This step**, **Tools**, and **Problems** tabs, following whichever step you select.

![Right Help panel opened to Problems from a failed scan with a direct Settings link](../images/help-panel.png)

### Docs tab, Results windows, Activity, and Notes

![In-app Docs home page with search, Get started checklist, and section tree](../images/docs-home.png)

- **Results windows:** Filterable, sortable tables with copy, CSV export, and drill-down drawers.
- **Activity drawer:** Tracks active scans across tools, elapsed times, and one-click cancellation. **History** opens the full page: every scan the framework has run, with filters for target, tool, outcome and who started it.
- **AI mode:** Fills the window with the steps an assistant takes, the scans it starts and the results coming in. See [Watch an assistant work](../assistants/watch-an-assistant-work.md).
- **Notes modal:** Stores searchable Markdown notes attached to any target (`Ctrl S` / `Cmd S` saves immediately).

## Related pages

- [Your first target](./your-first-target.md)
- [How workflows work](../workflows/how-workflows-work.md)
- [Read, filter and export results](../guides/read-filter-and-export-results.md)
- [Take notes](../guides/take-notes.md)
