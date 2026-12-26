---
title: SSTImap
type: tool
summary: Server-side template injection across 30+ engines.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Command injection and SSTI](../workflows/url/cmdi.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-sstimap-1` |
| Upstream | https://github.com/vladko312/SSTImap |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Command injection and SSTI](../workflows/url/cmdi.md).
2. On the **SSTImap** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Time-based delay (`--blind-delay`) | 4 seconds | int | 4 seconds |
| Boolean error regex (`--bool-err`) | Tool default | string | Passed to tool runner. |
| Boolean matching parameters (`--bool-match`) | code,header_count,byte_len,body_len,... | string | code,header_count,byte_len,body_len,... |
| Boolean true regex (`--bool-ok`) | Tool default | string | Passed to tool runner. |
| Cookies (`-C`) | name=value, one per row. Sent with every request, for authentication. The session tokens the framework already holds and the cookies the vector's recorded request carried are merged in; a cookie vector's own cookie is added and yours of that name is dropped | string | name=value, one per row. Sent with every request, for authentication. The session tokens the framework already holds and the cookies the vector's recorded request carried are merged in; a cookie vector's own cookie is added and yours of that name is dropped |
| Body data type (`--data-type`) | auto | string | auto |
| Delay between requests (`--delay`) | Tool default | float | Passed to tool runner. |
| Download a file (`-D`) | REMOTE LOCAL | string | REMOTE LOCAL |
| Engines to test (`-e`) | the detected one. Use * for all | string | the detected one. Use * for all |
| Language code to evaluate (`-X`) | Tool default | string | Passed to tool runner. |
| Try generic-engine payloads (`--generic`) | Tool default | On or off | Passed to tool runner. |
| Headers (`-H`) | Name: value, one per row. Sent with every request, for authentication | string | Name: value, one per row. Sent with every request, for authentication |
| Injection points (`-P`) | QBHC, meaning Query, Body, Headers and Cookies are ALL tested without a marker. This is why SSTImap needs no level for a cookie or a header | string | QBHC, meaning Query, Body, Headers and Cookies are ALL tested without a marker. This is why SSTImap needs no level for a cookie or a header |
| Include legacy payloads (`--legacy`) | off. These no longer work on current engine versions | On or off | off. These no longer work on current engine versions |
| Escaping level (`-l`) | 1, and the range is 1-5 | int | 1, and the range is 1-5 |
| Log HTTP responses (`--log-response`) | Tool default | On or off | Passed to tool runner. |
| Injection marker (`-M`) | *. The framework places it for a path vector | string | *. The framework places it for a path vector |
| Proxy (`-p`) | Tool default | string | Passed to tool runner. |
| Random user agent (`-A`) | Tool default | On or off | Passed to tool runner. |
| Expected remote shell (`--remote-shell`) | /bin/sh | string | /bin/sh |
| Techniques (`-r`) | REBT: Rendered, Error-based, Boolean blind, Time-based blind | string | REBT: Rendered, Error-based, Boolean blind, Time-based blind |
| Template code to evaluate (`-T`) | e.g. 7*7, to prove evaluation | string | e.g. 7*7, to prove evaluation |
| User agent (`-a`) | Tool default | string | Passed to tool runner. |
| Verify TLS certificates (`--verify-ssl`) | off | On or off | off |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **SSTImap** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> SSTImap sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> SSTImap tests query, body, headers and cookies without any marker (-P QBHC is its default), and reaches a path segment through its * marker. It was the only tool in this section to find the injection at all five insertion points.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/cmdi/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/cmdi/tools` | Signed-in user (api:read) |
| `GET` | `/api/cmdi/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/cmdi/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/cmdi/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/cmdi/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/cmdi/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/cmdi/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `manage_cmdi` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
