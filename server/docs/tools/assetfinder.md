---
title: Assetfinder
type: tool
summary: Subdomains from certificate and passive DNS sources.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Wildcard: Subdomain scraping](../workflows/wildcard/subdomain-scraping.md) |
| Touches the target | Queries public or third-party sources (does not probe target directly) |
| Needs | No API key required |
| Gives you | subdomains |
| Container | `ars0n-framework-v2-assetfinder-1` |
| Upstream | https://github.com/tomnomnom/assetfinder |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Wildcard: Subdomain scraping](../workflows/wildcard/subdomain-scraping.md).
2. On the **Assetfinder** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
This tool runs with framework defaults and has no separate per-tool configuration table. Global settings in [Custom HTTP](../reference/custom-http.md) and [API keys](../reference/api-keys.md) apply where relevant.
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Assetfinder** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> Assetfinder queries external public or keyed sources rather than probing the target directly. Keep API rate limits in mind and only work on targets you are authorized to test.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/assetfinder/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/assetfinder/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/assetfinder` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
