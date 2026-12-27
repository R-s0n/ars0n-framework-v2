---
title: Scan a wildcard automatically
type: how-to
summary: Auto scan, Wildfire and Slowburn, with your limits.
---

## Before you start

- Have at least one authorized **Wildcard** target (for example `*.northwind.example`) added in Ars0n Framework v2.
- Configure polite rate limits in **Settings > Rate limits** and any required bug bounty headers in **Settings > Custom HTTP** before starting automated workflows.
- Optional: if you plan to use **Slowburn**, have your HackerOne API username and token ready.

## Steps

Ars0n Framework gives you three levels of Wildcard automation:

### 1. Single-target Auto scan

1. Select a Wildcard target (`*.northwind.example`) in the target switcher.
2. Click **Configure** next to **Auto scan** in the Wildcard workspace header to choose which stages run (Active enumeration, Subdomain scraping, Consolidate and probe rounds 1 to 3, Brute force, JavaScript discovery, Metadata/Screenshots, and Nuclei) plus safety caps for maximum subdomains and live web servers.
3. Click **Auto scan**.
4. You can safely switch to another target in the target switcher while Auto scan runs; the server tracks each target's run state independently, and the **Activity** drawer shows live progress.

> [!NOTE]
> **Custom workflows are respected automatically.** If a Wildcard target uses a custom workflow that turned off certain steps or tools, Auto scan skips those steps and records them as `not_in_workflow` instead of running disabled tools.

### 2. Wildfire (many Wildcard targets in sequence)

1. Click **Global scans** in the top bar and select the **Wildfire** preset.
2. Check the Wildcard targets you want to scan.
3. Review the configured subdomain and live-server limits. Any target whose discovered counts exceed your configured caps is skipped automatically so huge scopes do not stall the queue.
4. Click **Start Wildfire**. Click **Cancel** at any time to stop the queue cleanly.
5. Keep the tab open until the queue finishes. Closing or reloading it drops the targets that are still waiting.

### 3. Slowburn (continuous HackerOne discovery)

1. Click **Global scans** in the top bar and select the **Slowburn** preset.
2. Verify your HackerOne API key (and choose whether to restrict to bounty-paying programs only).
3. Click **Start Slowburn**. Slowburn pulls authorized wildcard targets from HackerOne and runs Auto scan continuously until you click **Cancel**. What a program puts out of scope is saved as scope rules first. A program with an entry that no rule can hold is skipped. Keep the tab open while it runs.

## Check that it worked

- The current step label updates live in the workspace header, **Global scans**, and the **Activity** drawer.
- Completed Wildcard targets show populated subdomain counts, live web servers, and any Nuclei findings under the **Global scans > Findings** tab.

## If something goes wrong

- **Auto scan finished, but some steps failed:** One failed step does not stop the run. The message on the run names the steps that failed. Open the tool card of each one to see why, then start that tool again on its own.
- **Auto scan skips a step:** Check whether the step is toggled off in Auto scan configuration, omitted from the target's custom workflow (`not_in_workflow`), or skipped because the target exceeded your max subdomain or live-server limit.
- **Imported `.rs0n` target shows Auto scan as interrupted:** By design, `.rs0n` imports never auto-resume running scans so importing a file never generates unexpected traffic. Restart Auto scan manually if needed.

## Related pages

- [Scan many targets at once](./scan-many-targets-at-once.md)
- [Slow down or speed up](./slow-down-or-speed-up.md)
- [Build your own workflow](../workflows/build-your-own-workflow.md)
- [Run, stop and check a scan](./run-stop-and-check-a-scan.md)
