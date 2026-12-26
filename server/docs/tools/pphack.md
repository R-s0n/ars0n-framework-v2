---
title: pphack
type: tool
summary: Client-side prototype pollution.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Miscellaneous](../workflows/url/misc.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-pphack-1` |
| Upstream | https://github.com/edoardottt/pphack |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Miscellaneous](../workflows/url/misc.md).
2. On the **pphack** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Concurrency (`-c`) | 50 | int | 50 |
| Automatic exploitation (`-e`) | Tool default | On or off | Passed to tool runner. |
| Header (`-H`) | Tool default | string | Passed to tool runner. |
| Custom JavaScript to run (`-js`) | Tool default | string | Passed to tool runner. |
| Custom payload (`-p`) | Tool default | string | Passed to tool runner. |
| Proxy (`-px`) | Tool default | string | Passed to tool runner. |
| Rate limit (per second) (`-rl`) | Tool default | int | Passed to tool runner. |
| Timeout (s) (`-t`) | 20 | int | 20 |
| User-Agent (`-ua`) | Tool default | string | Passed to tool runner. |
| Verbose (`-v`) | Tool default | On or off | Passed to tool runner. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **pphack** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> pphack sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> pphack loads the page in headless Chrome and watches whether the page's own JavaScript merges attacker input into Object.prototype. That is why it only takes GET vectors: the payload travels in the URL, and a POST body never reaches the sink. It finds CLIENT-side pollution only; server-side prototype pollution is a different bug with different tooling.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/misc/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/misc/tools` | Signed-in user (api:read) |
| `GET` | `/api/misc/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/misc/{scope_target_id}/found-jwts` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/misc/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/misc/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/misc/{scope_target_id}/upload-candidates` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/misc/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |

**AI assistant:** Call `manage_misc` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
