---
title: Routing and WAF probe
type: tool
summary: Measures blocking and safe request rates before any tool runs.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Starting point](../workflows/url/starting-point.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | targets scanned |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Starting point](../workflows/url/starting-point.md).
2. On the **Routing and WAF probe** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
This tool runs with framework defaults and has no separate per-tool configuration table. Global settings in [Custom HTTP](../reference/custom-http.md) and [API keys](../reference/api-keys.md) apply where relevant.
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Routing and WAF probe** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> Routing and WAF probe sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

All limits count for each endpoint. A limit never keeps the probe from starting: at the request budget or the wall clock it stops, and at the trip budget (blocks that the firewall tests provoke on purpose) only the firewall tests end. The results list every test that was left out under **Skipped**.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `GET` | `/api/scopetarget/{id}/scans/waf-probe` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/waf-probe/abort/{scan_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/waf-probe/config-schema` | Signed-in user (api:read) |
| `GET` | `/api/waf-probe/config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/waf-probe/config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/waf-probe/dry-run/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/waf-probe/recommendations/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/waf-probe/recommendations/{scope_target_id}/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
