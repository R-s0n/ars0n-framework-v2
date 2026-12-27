---
title: Sort findings
type: how-to
summary: What to look at first, and how to close the rest.
---

## Before you start

- Run consolidation and active scanning on a URL target (or **Nuclei** / **Decision point** on a Wildcard target) so you have pointers, vector findings, or Nuclei results to triage.
- Remember that every automated finding is a **lead** until you reproduce and verify it manually against the real target.

## Steps

### 1. Start with evidence strength in Pointers (URL workflow)

1. Open **Consolidate attack vectors** (or an individual vector step) and open **Pointers**.
2. Read the **coverage summary chips** at the top first (`vectors`, `reflection`, `findings`, `triage`). An `unknown` count means that input was never answered (for example a credential the probe refused to burn, an error, or an untested input), **not** that it came back clean.
3. Sort by rank and focus on the strongest evidence tiers first:

| Evidence strength | Meaning | What to do first |
| --- | --- | --- |
| **`delta_checked`** | A probe was sent and compared against a clean baseline. Strongest automated evidence the framework produces. | Open the detail drawer, inspect the exact captured wire bytes, and verify manually first. |
| **`tool_reported`** | A scanner reported a finding on the current run (verified against the canary `oracle` where applicable). | Check the evidence snippet and replay the request in **HTTP request flows** to confirm impact. |
| **`probe_observed`** | A probe received a notable response without a baseline comparison. | Send a clean baseline request alongside the probe in **Replay** to rule out normal endpoint behavior. |
| **`prior_finding`** | Flagged on an earlier scan rather than today's run. | Re-test against the live app to confirm it has not been patched. |
| **`passive_echo`** | Found in stored crawl text with no active probe sent. | Send an active probe to check encoding and context before spending time on it. |

4. Check the **evidence origin** badge inside the detail drawer:
   - **`captured`** / **`triage_fidelity_container`:** Real wire bytes sent and received.
   - **`reconstructed`:** Composed from vector metadata by the framework. Always send it and inspect the live response before quoting it in a report.

### 2. Prioritize Nuclei and Wildcard targets by ROI

- In a Wildcard target, open **Decision point** and sort live servers by **ROI score** to pick custom apps, login portals, and APIs over static pages.
- In **Global scans > Findings** (or **Nuclei scanning > Results**), filter to `critical`, `high`, and `medium` first, verify against the live server, and dismiss noisy `info` or false-positive templates so your working queue stays small.

### 3. Record confirmed findings and close noise

- For every confirmed bug, save the exact request, response, and impact in **Notes** (see [Take notes](./take-notes.md)) or mark the matching item in **Threat model results**.
- Close out false positives and out-of-scope duplicates so you do not re-investigate them later.

## Check that it worked

- High-strength (`delta_checked`, `tool_reported`) and high-severity items are either verified with live HTTP proof in your notes or explicitly closed as false positives.
- Unchecked coverage gaps (`unknown` chips) are noted so you know what still requires manual testing.

## If something goes wrong

- **Active vector scan withheld its clean verdict:** Check whether the internal canary `oracle` check failed in scan details; a withheld verdict warns you that the scanner itself failed to detect the known-vulnerable canary rather than proving the target is safe.

## Related pages

- [Read, filter and export results](./read-filter-and-export-results.md)
- [Replay and change a request](./replay-and-change-a-request.md)
- [Take notes](./take-notes.md)
- [Consolidate attack vectors](../workflows/url/attack-vectors.md)
