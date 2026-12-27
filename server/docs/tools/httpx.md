---
title: httpx
type: tool
summary: Finds live web servers, with status and title.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Wildcard: Consolidate and probe, round 1](../workflows/wildcard/consolidate-round-1.md); [Wildcard: Consolidate and probe, round 2](../workflows/wildcard/consolidate-round-2.md); [Wildcard: Consolidate and probe, round 3](../workflows/wildcard/consolidate-round-3.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | live web servers |
| Container | `ars0n-framework-v2-httpx-1` |
| Upstream | https://github.com/projectdiscovery/httpx |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Wildcard: Consolidate and probe, round 1](../workflows/wildcard/consolidate-round-1.md).
2. On the **Consolidate and probe** card, press **Configure** if this tool exposes per-target options.
3. Press **Probe** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Global rate limit (Settings, Rate limits) | `150` | 1 to 500 | Requests per second. |
<!-- /generated -->

httpx takes no screenshots. Run [Screenshots](./screenshots.md) or **Metadata** after it.

httpx asks the DNS of your computer, so it also finds servers that only your own network knows. Fill in **Resolvers** to ask other DNS servers.

## Read the results

Press **Live web servers** on the **Consolidate and probe** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> httpx sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `GET` | `/api/httpx-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/httpx-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/httpx/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/httpx/{scanID}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/httpx` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
