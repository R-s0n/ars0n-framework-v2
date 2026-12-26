---
title: Ghauri
type: tool
summary: SQL injection detection with fewer requests.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: SQL and NoSQL injection](../workflows/url/sqli.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-ghauri-1` |
| Upstream | https://github.com/r0oth3x49/ghauri |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: SQL and NoSQL injection](../workflows/url/sqli.md).
2. On the **Ghauri** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| DBMS banner (`--banner`) | Tool default | On or off | Passed to tool runner. |
| True status code (`--code`) | Tool default | int | Passed to tool runner. |
| Column (`-C`) | Tool default | string | Passed to tool runner. |
| Confirm injected payloads (`--confirm`) | Tool default | On or off | Passed to tool runner. |
| Cookies (`--cookie`) | name=value; name2=value2. The target cookie of a cookie vector is added and marked alongside these | string | name=value; name2=value2. The target cookie of a cookie vector is added and marked alongside these |
| Current database (`--current-db`) | Tool default | On or off | Passed to tool runner. |
| Current user (`--current-user`) | Tool default | On or off | Passed to tool runner. |
| Database (`-D`) | Tool default | string | Passed to tool runner. |
| Force DBMS (`--dbms`) | Tool default | string | Passed to tool runner. |
| Delay between requests (`--delay`) | 0 seconds, whole seconds only | int | 0 seconds, whole seconds only |
| Dump table entries (`--dump`) | Tool default | On or off | Passed to tool runner. |
| Fetch using operator (`--fetch-using`) | between or in | string | between or in |
| Force HTTPS (`--force-ssl`) | Tool default | On or off | Passed to tool runner. |
| List columns (`--columns`) | Tool default | On or off | Passed to tool runner. |
| Count entries (`--count`) | Tool default | On or off | Passed to tool runner. |
| List databases (`--dbs`) | Tool default | On or off | Passed to tool runner. |
| List tables (`--tables`) | Tool default | On or off | Passed to tool runner. |
| Headers (`-H`) | Name: value. The target header of a header vector is added and marked alongside these | string | Name: value. The target header of a header vector is added and marked alongside these |
| Host header (`--host`) | Tool default | string | Passed to tool runner. |
| Server hostname (`--hostname`) | Tool default | On or off | Passed to tool runner. |
| Ignore status codes (`--ignore-code`) | Tool default | string | Passed to tool runner. |
| Level (`--level`) | 1 (ghauri's range is 1-3). The framework marks its target explicitly, so this is not needed for cookies or headers | int | 1 (ghauri's range is 1-3). The framework marks its target explicitly, so this is not needed for cookies or headers |
| First row (`--start`) | Tool default | int | Passed to tool runner. |
| Last row (`--stop`) | Tool default | int | Passed to tool runner. |
| Imitate a smartphone (`--mobile`) | Tool default | On or off | Passed to tool runner. |
| False string (`--not-string`) | Tool default | string | Passed to tool runner. |
| Payload prefix (`--prefix`) | Tool default | string | Passed to tool runner. |
| Proxy (`--proxy`) | Tool default | string | Passed to tool runner. |
| Random user agent (`--random-agent`) | Tool default | On or off | Passed to tool runner. |
| Referer (`--referer`) | Tool default | string | Passed to tool runner. |
| Retries (`--retries`) | 3 | int | 3 |
| Do not URL-encode these characters (`--safe-chars`) | e.g. [] | string | e.g. [] |
| Skip URL encoding (`--skip-urlencode`) | Tool default | On or off | Passed to tool runner. |
| True string (`--string`) | Tool default | string | Passed to tool runner. |
| Payload suffix (`--suffix`) | Tool default | string | Passed to tool runner. |
| Table (`-T`) | Tool default | string | Passed to tool runner. |
| Techniques (`--technique`) | BEST | string | BEST |
| Compare text only (`--text-only`) | Tool default | On or off | Passed to tool runner. |
| Threads (`--threads`) | 1 | int | 1 |
| Time-based delay (`--time-sec`) | 5 seconds | int | 5 seconds |
| Timeout (`--timeout`) | 30 seconds | int | 30 seconds |
| User agent (`-A`) | Tool default | string | Passed to tool runner. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Ghauri** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> Ghauri sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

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
