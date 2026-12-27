---
title: Scan many targets at once
type: how-to
summary: Global scans across every target you own.
---

## Before you start

- Have two or more authorized **Wildcard** targets in your workspace (or a configured HackerOne API key if using **Slowburn**).
- Set conservative rate limits under **Settings > Rate limits** and required headers under **Settings > Custom HTTP** first, because global scans iterate through multiple targets automatically.

## Steps

### 1. Open Global scans

Click **Global scans** in the top bar (or open the toolbar menu on narrow screens under 960 px).

### 2. Choose Wildfire or Slowburn on the Runs tab

- **Wildfire:**
  1. Select the **Wildfire** preset.
  2. Check the Wildcard targets you want in this batch (filter by status chips to pick un-scanned or previously scanned targets).
  3. Review the per-target subdomain and live-server limits from your Auto scan configuration. Targets exceeding those caps skip automatically so one giant domain does not block the rest of the batch.
  4. Click **Start Wildfire**.
- **Slowburn:**
  1. Select the **Slowburn** preset.
  2. Enter your HackerOne API key, click **Verify key**, and choose whether to use only programs that pay bounties.
  3. Click **Start Slowburn**. Slowburn continuously picks eligible HackerOne wildcard targets and runs Auto scan on each one until you cancel.

Keep the tab open until the queue finishes. Wildfire and Slowburn start the next target from this tab, so closing or reloading it drops the targets that are still waiting. The Auto scan that is already running carries on.

### 3. Review aggregated findings across all targets

1. Switch to the **Findings** tab inside **Global scans**.
2. Review all latest **Nuclei** findings aggregated across your Wildcard targets in one searchable, sortable table.
3. Filter by severity (`critical`, `high`, `medium`, `low`, `info`), template ID, or target domain, then jump into the individual target to verify any real finding manually.

## Check that it worked

- The **Runs** tab shows live elapsed time, current target, current step, and completed counts per target.
- The **Findings** tab aggregates Nuclei results across every completed Wildcard target.

## If something goes wrong

- **A target was skipped during Wildfire:** Check its subdomain or live-server count against your Auto scan limits. Raise the limit or run that large target individually with tighter rate limits.
- **Need to stop mid-batch:** Click **Cancel Wildfire** or **Cancel Slowburn**. The currently executing scanner container stops cleanly via `docker-broker` and remaining queued targets are cancelled.

## Related pages

- [Scan a wildcard automatically](./scan-a-wildcard-automatically.md)
- [Start from a HackerOne program](../tutorials/start-from-a-hackerone-program.md)
- [Slow down or speed up](./slow-down-or-speed-up.md)
- [Sort findings](./sort-findings.md)
