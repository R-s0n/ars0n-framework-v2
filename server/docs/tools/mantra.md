---
title: Mantra
type: tool
summary: API keys and credentials hardcoded in JavaScript and HTML.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Secrets and data leaks](../workflows/url/sensitive-leak.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-mantra-1` |
| Upstream | https://github.com/brosck/mantra |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Secrets and data leaks](../workflows/url/sensitive-leak.md).
2. On the **Mantra** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Cookies (`-c`) | name=value | string | Sent with every request. |
| Detailed output (`-d`) | Tool default | On or off | Passed to tool runner. |
| URLs to scan | https://example.com/app.js | csv | One per line. Only these URLs are scanned. |
| Extra pattern (`-ep`) | regex | string | Also reports text that matches this pattern. |
| Requests at the same time (`-t`) | 50 | int | 50 |
| User agent (`-ua`) | Mantra | string | Mantra |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Mantra** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> Mantra sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> Mantra reads the JavaScript and HTML an endpoint serves and looks for hardcoded API keys and credentials in it. It takes its targets on stdin. What it reports is pattern matching rather than proof, so treat a hit as something to check rather than as a confirmed credential: TruffleHog is the tool that tries the key.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/sensitive-leak/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/sensitive-leak/tools` | Signed-in user (api:read) |
| `GET` | `/api/sensitive-leak/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/sensitive-leak/{scope_target_id}/candidate-endpoints` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/sensitive-leak/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/sensitive-leak/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/sensitive-leak/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/sensitive-leak/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `manage_sensitive_leak` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
