---
title: waybackurls
type: tool
summary: Every URL the Wayback Machine knows for the scoped hosts.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Archive and JavaScript mining](../workflows/url/archive-js-mining.md) |
| Touches the target | Queries public or third-party sources (does not probe target directly) |
| Needs | No API key required |
| Gives you | endpoints |
| Upstream | https://github.com/tomnomnom/waybackurls |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Archive and JavaScript mining](../workflows/url/archive-js-mining.md).
2. On the **waybackurls** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Include subdomains of each host | `Off` | On or off | Queries Wayback Machine across all subdomains. Hosts that are not in scope yet are listed for you to allow, and no tool requests them. |
| Timeout per host (minutes) | `10` | 1 to 60 | Maximum runtime per host. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **waybackurls** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> waybackurls queries external public or keyed sources rather than probing the target directly. Keep API rate limits in mind and only work on targets you are authorized to test.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `GET` | `/api/scopetarget/{id}/scans/waybackurls` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/waybackurls-url-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/waybackurls-url-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/waybackurls/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/waybackurls/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
