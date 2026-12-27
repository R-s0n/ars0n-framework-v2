---
title: Subdomainizer
type: tool
summary: Subdomains and secrets found in JavaScript files.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Wildcard: JavaScript and link discovery](../workflows/wildcard/javascript-discovery.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | subdomains |
| Container | `ars0n-framework-v2-subdomainizer-1` |
| Upstream | https://github.com/nsonaniya2010/SubDomainizer |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Wildcard: JavaScript and link discovery](../workflows/wildcard/javascript-discovery.md).
2. On the **Subdomainizer** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Keep cloud addresses | Off. | On or off | Adds the cloud storage and cloud service addresses found in pages and scripts to the scan output. |
| Keep secrets found on GitHub | Off. | On or off | Adds the keys and tokens found on GitHub to the scan output. Needs the GitHub search to be on. |
| Keep secrets found in pages and scripts | They are not shown. | On or off | Adds the keys and tokens found in pages and scripts to the scan output. |
| Cookie (`-c`) | None. | string | Sent with every request. With a session cookie the scan also reads scripts that only load after login. Warning: Stored with this target's settings and visible to anyone who can open them. |
| More root domains to look for (`-d`) | Only the domain being scanned. | string | Also looks for the target's other domains in the same pages, such as example.com,example.org. Warning: Separate them with commas and no spaces. The list of subdomains still only keeps names below the scope target; the others appear in the scan output. |
| Search GitHub too (`-g`) | Off. | On or off | Searches public code on GitHub for the domain and looks for host names and secrets in it. Warning: Needs a GitHub token. Without one the search is skipped. |
| GitHub token (`-gt`) | None. | string | Used for the GitHub search. A token without any special rights is enough. Warning: Stored with this target's settings and visible to anyone who can open them. |
| Follow certificate names (`-san`) | Off. | same, all | Reads the names on the TLS certificate of every host found. same stays on the target's domain, all follows every name. Warning: all connects to hosts that share a certificate with the target and may be out of scope. |
| Check TLS certificates (`-k`) | Off. Hosts with an invalid certificate are scanned too. | On or off | Turn it on to skip hosts whose certificate is not valid. Warning: Many hosts below a wildcard have such a certificate, so you can lose most of the results. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Subdomainizer** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> Subdomainizer sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `GET` | `/api/scopetarget/{id}/scans/subdomainizer` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/subdomainizer/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/subdomainizer/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
