---
title: URL workflow
type: step
summary: Work the servers you picked, each in its own URL workflow.
---

## What this step is for

Pick the web servers worth your time from those the port scan found, and test each one in its own URL workflow.

## What it needs

Live web servers discovered in [Live web servers (on-prem)](./live-web-servers.md) for the active Company target (for example `Northwind Group`). Run **Capture metadata** there first. It finds out who each server is.

## Do this

1. Look at the servers from the top. Those with the most clues come first. The switch next to **Sort** changes between the list and the pictures.
2. Click a server to see why it is worth a look: its points, the clues they come from, and every name and address it has.
3. Click **Test** to open it as a URL target.
   - If that URL target already exists, Ars0n Framework reuses it instead of creating a duplicate.
   - If the parent Company target is **restricted**, the new child URL target automatically stays **restricted** with the same collaborators.
4. Click the child URL target to jump directly into its URL workflow. Use the clickable parent path at the top of the left rail (or your browser Back button) to return to the Company target at any time.

## What the clues mean

| Clue | Why it matters | Points |
| --- | --- | --- |
| Hidden server | It answers with an error to its IP address, but shows a page when asked for the name in its certificate. Scans by address miss it. | 25 |
| Sign-in page | Someone can log in here, so accounts and sessions are in play. | 25 |
| Gateway, such as NetScaler or Cisco VPN | The product is known, and products like this have a history of serious bugs. | 15 |
| Mismatched certificate | The certificate is made for another name than the address you asked for. | 15 |
| Paths crash | Some paths answer with a server error (500). | 15 |
| Name leads elsewhere | The name in the certificate leads to another server. This could be an old or spare copy. | 10 |
| Sign-in jumps to a second host | Check what gets passed along on the way. | 10 |
| On their own network | It was found in the address ranges of the company. | 10 |

The other points come from cookies, headers, pages and technology. Clues only change the order. No server is left out.

## Name or IP address

Tests go to the name when it leads to this server and to no other. The IP address stays with the target, so the scope and the browser extension know both.

When the name leads somewhere else, tests stay on the IP address and ask it for that name. That way they never reach the wrong server. GoSpider cannot ask for a name, and says so in its results.

## What good looks like

Only the high-value web servers worth manual and authenticated testing are promoted into child URL targets, keeping your target switcher clean and focused while every child keeps its link back to the Company target.

## The tools

This step is a built-in workflow handoff rather than a standalone scanner. Each promoted host opens a full URL workflow starting at [Starting point](../url/starting-point.md).

## What comes next

- [Starting point](../url/starting-point.md): Crawl the promoted web server by hand and profile its routing and WAF.
- [Full attack surface](./attack-surface.md): Consolidate everything discovered across the Company target into one inventory.
