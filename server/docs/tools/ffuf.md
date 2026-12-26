---
title: FFUF
type: tool
summary: Hidden paths and parameters, brute-forced in a paced scan flow.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Hidden vectors: brute force](../workflows/url/hidden-vectors-brute-force.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Upstream | https://github.com/ffuf/ffuf |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Hidden vectors: brute force](../workflows/url/hidden-vectors-brute-force.md).
2. On the **FFUF** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
This tool runs with framework defaults and has no separate per-tool configuration table. Global settings in [Custom HTTP](../reference/custom-http.md) and [API keys](../reference/api-keys.md) apply where relevant.
<!-- /generated -->

## Read the results

Press **Results** or the count on the **FFUF** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> ffuf sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `GET` | `/api/ffuf-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/ffuf-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/ffuf-url/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/ffuf-url/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/ffuf-wordlists` | Signed-in user (api:read) |
| `POST` | `/api/ffuf-wordlists/upload` | Admin only |
| `DELETE` | `/api/ffuf-wordlists/{wordlist_id}` | Admin only |
| `GET` | `/api/scopetarget/{id}/scans/ffuf-url` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
