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
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Read the database version (`--banner`) | Tool default | On or off | Passed to tool runner. |
| Status code when the answer is true (`--code`) | Tool default | int | Use it when the scan cannot tell a true answer from a false one by itself. |
| Columns to read (`-C`) | Tool default | string | Passed to tool runner. |
| Check each finding again (`--confirm`) | Tool default | On or off | Passed to tool runner. |
| Cookies (`--cookie`) | name=value; name2=value2 | string | Sent with every request. |
| Read the current database name (`--current-db`) | Tool default | On or off | Passed to tool runner. |
| Read the current database user (`--current-user`) | Tool default | On or off | Passed to tool runner. |
| Database to read (`-D`) | Tool default | string | Passed to tool runner. |
| Database type (`--dbms`) | found automatically | string | Set it if you know the database. The scan is then shorter. |
| Pause between requests (`--delay`) | 0 seconds | int | Whole seconds only. |
| Read table rows (`--dump`) | off | On or off | Copies real data, possibly personal data. Set the database, table, columns and rows first, and read only what proves the finding. |
| Operator for reading data (`--fetch-using`) | between | string | Between or in. Try the other one if a filter blocks the scan. |
| Always use HTTPS (`--force-ssl`) | Tool default | On or off | Passed to tool runner. |
| List columns (`--columns`) | Tool default | On or off | Passed to tool runner. |
| Count the rows of tables (`--count`) | Tool default | On or off | Passed to tool runner. |
| List databases (`--dbs`) | Tool default | On or off | Passed to tool runner. |
| List tables (`--tables`) | Tool default | On or off | Passed to tool runner. |
| Headers (`-H`) | Name: value | string | Sent with every request. |
| Host header (`--host`) | Tool default | string | Passed to tool runner. |
| Read the server name (`--hostname`) | Tool default | On or off | Passed to tool runner. |
| Ignore these status codes (`--ignore-code`) | 401 | string | 401 |
| Level (`--level`) | 1 | int | 1 to 3. A higher level tries more payloads and takes longer. Cookies and headers are tested at every level. |
| First row to read (`--start`) | Tool default | int | Passed to tool runner. |
| Last row to read (`--stop`) | all rows | int | all rows |
| Act as a smartphone (`--mobile`) | Tool default | On or off | Passed to tool runner. |
| Text on the page when the answer is false (`--not-string`) | Tool default | string | Use it when the scan cannot tell a true answer from a false one by itself. |
| Payload prefix (`--prefix`) | Tool default | string | Text before each payload. Use it if you know how the query is built. |
| Proxy (`--proxy`) | http://127.0.0.1:8080 | string | Use an address the Ghauri container can reach. |
| Random user agent (`--random-agent`) | Tool default | On or off | Uses the name of a random browser. |
| Referer (`--referer`) | Tool default | string | Passed to tool runner. |
| Retries (`--retries`) | 3 | int | How often a request is repeated after a connection problem. |
| Characters that are not URL encoded (`--safe-chars`) | [] | string | [] |
| Do not URL encode payloads (`--skip-urlencode`) | Tool default | On or off | Passed to tool runner. |
| Text on the page when the answer is true (`--string`) | Tool default | string | Use it when the scan cannot tell a true answer from a false one by itself. |
| Payload suffix (`--suffix`) | Tool default | string | Text after each payload. Use it if you know how the query is built. |
| Table to read (`-T`) | Tool default | string | Passed to tool runner. |
| Techniques (`--technique`) | BEST | string | B is boolean, E error, S stacked queries and T time. Leave letters out for a shorter scan. |
| Compare only the text of the page (`--text-only`) | Tool default | On or off | Use it when the scan cannot tell a true answer from a false one by itself. |
| Requests at the same time (`--threads`) | 1 | int | 1 |
| Delay in time-based tests (`--time-sec`) | 5 seconds | int | Raise it for a slow target. |
| Request timeout (`--timeout`) | 30 seconds | int | 30 seconds |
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
