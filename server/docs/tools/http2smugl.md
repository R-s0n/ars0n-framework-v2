---
title: http2smugl
type: tool
summary: HTTP/2 to HTTP/1.1 downgrade smuggling.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Request smuggling](../workflows/url/smuggling.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-http2smugl-1` |
| Upstream | https://github.com/neex/http2smugl |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Request smuggling](../workflows/url/smuggling.md).
2. On the **http2smugl** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Send to this address instead (`--connect-to`) | 10.0.0.1:443 | string | 10.0.0.1:443 |
| Threads (`--threads`) | 100 | int | 100 |
| Per-request timeout (`--timeout`) | 10s | string | 10s |
| Try HTTP/3 as well (`--try-http3`) | Tool default | On or off | Passed to tool runner. |
| Verbose (log timeouts and resets too) (`--verbose`) | Tool default | On or off | Passed to tool runner. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **http2smugl** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> http2smugl sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> http2smugl looks for one specific thing: a front-end that accepts an HTTP/2 header it should reject and passes the damage into the HTTP/1.1 request it forwards. It therefore needs an HTTPS target and refuses plain http. It reports whether two request variants were DISTINGUISHABLE, which is not the same as vulnerable: its own author lists Amazon ELB, Apache Traffic Server, IIS and WAFs as things that look distinguishable without being exploitable. A result distinguishable only by timing is the weakest of these and often means the target simply timed out.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/smuggling/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/smuggling/tools` | Signed-in user (api:read) |
| `GET` | `/api/smuggling/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/smuggling/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/smuggling/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/smuggling/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/smuggling/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/smuggling/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `manage_smuggling` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
