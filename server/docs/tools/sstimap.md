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
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Delay in time-based tests (`--blind-delay`) | 4 seconds | int | 4 seconds |
| Pattern when the answer is an error (`--bool-err`) | regex | string | regex |
| What to compare in boolean tests (`--bool-match`) | code,header_count,byte_len,body_len | string | code,header_count,byte_len,body_len |
| Pattern when the answer is true (`--bool-ok`) | regex | string | regex |
| Cookies (`-C`) | name=value | string | Sent with every request, together with the session of this target. |
| Format of the body (`--data-type`) | auto | string | auto |
| Pause between requests (`--delay`) | Tool default | float | In seconds. |
| Template engine to test (`-e`) | found automatically | string | Use * to test all engines. |
| Code to run (`-X`) | Tool default | string | Runs on the target in the language of the application. Use a harmless line. |
| Also try general payloads (`--generic`) | Tool default | On or off | Passed to tool runner. |
| Headers (`-H`) | Name: value | string | Sent with every request, together with the session of this target. |
| Inputs to test (`-P`) | QBHC | string | Q is the query, B the body, H headers and C cookies. |
| Also try payloads for old versions (`--legacy`) | off | On or off | These do not work on current template engines. |
| Escaping level (`-l`) | 1 | int | 1 to 5. A higher level tries more ways out of the surrounding code and sends more requests. |
| Store the responses in the output (`--log-response`) | Tool default | On or off | Passed to tool runner. |
| Injection marker (`-M`) | * | string | Marks the place of the payload. The framework sets it for path vectors. |
| Proxy (`-p`) | http://127.0.0.1:8080 | string | Use an address the SSTImap container can reach. |
| Random user agent (`-A`) | Tool default | On or off | Uses the name of a random browser. |
| Techniques (`-r`) | REBT | string | R shows the result, E uses errors, B is boolean and T uses time. Leave letters out for a shorter scan. |
| Template code to run (`-T`) | 7*7 | string | Runs in the template engine of the target. A calculation is enough to prove the finding. |
| User agent (`-a`) | Tool default | string | Passed to tool runner. |
| Check certificates (`--verify-ssl`) | off | On or off | off |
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
