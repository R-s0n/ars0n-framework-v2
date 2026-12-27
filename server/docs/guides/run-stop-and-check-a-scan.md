---
title: Run, stop and check a scan
type: how-to
summary: What the states mean and what happens when you stop.
---

## Before you start

- Select an active Company, Wildcard, or URL scope target.
- Make sure any prerequisite step for the tool has completed (or click **Show the tools anyway** if you intentionally want to override a soft step lock).
- Confirm any required API keys or rate limits are configured before starting active tools.

## Steps

### 1. Start a scan

1. Navigate to the step in the left rail and locate the tool card.
2. Optional: click **Configure** on the card to adjust per-tool options (such as depth, concurrency, wordlist, or custom flags) or click `?` to open that tool's reference page in the right Help panel.
3. Click the first button on the tool card. It says what the tool does: **Scan**, **Probe**, **Capture** or **Consolidate**.

### 2. Watch live progress

You can monitor running scans in two places:

- **On the tool card:** Shows the current run status, elapsed clock, and latest summary count.
- **In the Activity drawer:** Click **Activity** in the top bar to see every active and recent scan across tools and targets in one view.

### 3. Understand scan states

| State | What it means |
| --- | --- |
| **Pending / Running** | The API queued the job and `docker-broker` is executing the allowlisted scanner container (auto-starting the container first if it was stopped). |
| **Completed / Success** | The tool exited cleanly and results were saved to PostgreSQL (a run can finish cleanly with `0` results if nothing matched). |
| **Partial** | The tool was stopped at its time limit, for all or some of its web servers. The results found up to then are saved, and the run names the web servers that did not finish. An attack tool also shows this when it could not test some of its vectors. |
| **Nothing tested** | An attack tool finished without testing a single vector, so zero findings says nothing about the target. The card gives the reason. |
| **Failed / Error** | The tool exited non-zero, timed out, hit a rate limit, or lacked required inputs/keys. Click **View details** for the raw output or **How to fix it** to open the matching fix in the Help panel. |
| **Cancelled / Interrupted** | You stopped the scan manually, or an Auto scan was exported while running and imported quietly as interrupted. |

### 4. Stop a running scan

1. Click **Cancel** on the running tool card (or inside the **Activity** drawer).
2. Ars0n Framework sends remote container process cancellation through `docker-broker`, stopping the scanner binary inside its container cleanly and marking the scan record as cancelled without corrupting previously saved scans.

## Check that it worked

- Running scans update live in **Activity** and transition to **Completed** with a clickable **Results** button when done.
- Cancelling a running scan terminates the scanner process and updates its status pill to **Cancelled** within a few seconds.

## If something goes wrong

- **Scan fails immediately:** Click **How to fix it** next to **View details** on the failed run strip to open the exact troubleshooting entry in the right Help panel.
- **Scan finishes with zero findings:** Check prerequisite data, scope rules, and rate limits. See [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md).

## Related pages

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Slow down or speed up](./slow-down-or-speed-up.md)
- [Scan a wildcard automatically](./scan-a-wildcard-automatically.md)
- [Read, filter and export results](./read-filter-and-export-results.md)
