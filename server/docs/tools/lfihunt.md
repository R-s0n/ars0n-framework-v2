---
title: LFIHunt
type: tool
summary: Five file inclusion checks over a URL list.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Local file inclusion](../workflows/url/lfi.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-lfihunt-1` |
| Upstream | https://github.com/Chocapikk/LFIHunt |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Local file inclusion](../workflows/url/lfi.md).
2. On the **LFIHunt** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Requests at the same time (`-t`) | 50 | int | Lower it for a fragile target. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **LFIHunt** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> LFIHunt sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> LFIHunt's menu is interactive, but it ships a batch scanner and that is what runs here. Five of its seven checks run headless: PHP filter chains, the filter wrapper, php://input, data:// and /proc/self/environ. The other two are behind a prompt that defaults to no, so they are skipped whether or not there is a terminal. Its checks are PHP's, so a target that is not PHP will correctly report nothing. IT CANNOT BE AUTHENTICATED: scanner.py declares only an input file, an output file and a thread count, and its checkers build requests carrying no cookie and no header, so every result here is an anonymous one however many session tokens the framework holds. On an application whose surface is behind a login, that makes its zero meaningless; use LFImap, which is sent the credentials.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/lfi/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/lfi/tools` | Signed-in user (api:read) |
| `GET` | `/api/lfi/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/lfi/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/lfi/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/lfi/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/lfi/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/lfi/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `manage_lfi` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
