---
title: snallygaster
type: tool
summary: Leftover files such as .git, .env and backups.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Secrets and data leaks](../workflows/url/sensitive-leak.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-snallygaster-1` |
| Upstream | https://github.com/hannob/snallygaster |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Secrets and data leaks](../workflows/url/sensitive-leak.md).
2. On the **snallygaster** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Debug output (`-d`) | Tool default | On or off | Passed to tool runner. |
| Endpoints to scan (one per line) | https://target/app/admin/ | csv | https://target/app/admin/ |
| Include informational tests (`-i`) | Tool default | On or off | Passed to tool runner. |
| Include noisy tests (boring bugs, no security issue) (`-n`) | Tool default | On or off | Passed to tool runner. |
| Only these tests (comma separated) (`-t`) | Tool default | string | Passed to tool runner. |
| User-Agent (`--useragent`) | Tool default | string | Passed to tool runner. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **snallygaster** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> snallygaster sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> snallygaster checks one DIRECTORY for the files people leave behind: .git, .svn, .env, .DS_Store, backups, private keys, core dumps, phpinfo and server-status. It scans the site root by default, which is the usual mistake, so the framework points it at whichever endpoint you picked instead: these files sit wherever the application was deployed, which is normally a subdirectory. Costs about 189 requests per endpoint. When it finds a .git, take that directory over to Exposed Git Directories below.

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
