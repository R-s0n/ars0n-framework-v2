---
title: SQLiDetector
type: tool
summary: Error-based SQL injection, flagged from database errors.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: SQL and NoSQL injection](../workflows/url/sqli.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-sqlidetector-1` |
| Upstream | https://github.com/eslam3kl/SQLiDetector |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: SQL and NoSQL injection](../workflows/url/sqli.md).
2. On the **SQLiDetector** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Headers (`-H`) | Name: value, one per line. These are STATIC values, they are not fuzzed | string | Name: value, one per line. These are STATIC values, they are not fuzzed |
| Proxy (`-p`) | http://127.0.0.1:8080 | string | http://127.0.0.1:8080 |
| Timeout (`-t`) | 10 seconds | int | 10 seconds |
| Threads (`-w`) | 10 | int | 10 |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **SQLiDetector** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> SQLiDetector sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> SQLiDetector issues requests.get only, appending each of its 14 payloads to a query parameter and matching 153 database-error regexes against the response. It has no cookie option, no method override and no request body, so only query vectors are eligible. It is a triage pass: what it flags is an error message, which sqlmap or Ghauri then confirm or dismiss.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/sqli/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/sqli/tools` | Signed-in user (api:read) |
| `GET` | `/api/sqli/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/sqli/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/sqli/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/sqli/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/sqli/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/sqli/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `manage_sqli` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
