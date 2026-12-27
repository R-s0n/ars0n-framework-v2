---
title: CacheBoom
type: tool
summary: Web cache deception and cache poisoning.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Web cache poisoning](../workflows/url/cache.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-cacheboom-1` |
| Upstream | https://github.com/omranisecurity/CacheBoom |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Web cache poisoning](../workflows/url/cache.md).
2. On the **CacheBoom** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Cookies (`-c`) | name=value; name2=value2 | string | name=value; name2=value2 |
| Threads (`-t`) | 10. Also used as a rate limit: CacheBoom sleeps 1/threads seconds between requests | int | 10. Also used as a rate limit: CacheBoom sleeps 1/threads seconds between requests |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **CacheBoom** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> CacheBoom sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> CacheBoom's poisoning mode tries 17 headers and no parameters, and its check is `reflected in the body`: the cache-hit half of the condition is dead code, so a match means the header is reflected, not that anything was cached. Those findings are recorded as unconfirmed. Its deception mode does verify a cache hit and is sound. Its URL validator also rejects hosts without a dot.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/cache/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/cache/tools` | Signed-in user (api:read) |
| `GET` | `/api/cache/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/cache/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/cache/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/cache/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/cache/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/cache/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `manage_cache` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
