---
title: LinkFinder
type: tool
summary: Endpoints read from crawled JavaScript files.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Archive and JavaScript mining](../workflows/url/archive-js-mining.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | endpoints |
| Upstream | https://github.com/GerbenJavado/LinkFinder |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Workflows](../workflows/how-workflows-work.md).
2. On the **LinkFinder** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Input source | `both` | both, discovered_js, target | Read target page, discovered JavaScript, or both. |
| Max JS files (0 = no limit) | `0` | 0 to 5000 | Cap number of JS files scanned. Zero scans all. |
| Delay between files (ms) | `0` | 0 to 10000 | Pause between fetching JS files. |
| Timeout (s) | `10` | 1 to 120 | HTTP timeout per JS file. |
| Endpoint regex filter | `Empty` | text | Passed to -r, e.g. ^/api/. |
| Follow script tags on target page (-d) | `On` | On or off | Scans inline and linked scripts on the target page. |
| Keep relative endpoints | `On` | On or off | Retains relative paths found inside scripts. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **LinkFinder** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> LinkFinder sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `GET` | `/api/linkfinder-js-files/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/linkfinder-url-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/linkfinder-url-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/linkfinder-url/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/linkfinder-url/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/linkfinder-url` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
