---
title: domdig
type: tool
summary: DOM XSS in a headless Chromium.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Cross-site scripting](../workflows/url/xss.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-domdig-1` |
| Upstream | https://github.com/fcavallarin/domdig |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Cross-site scripting](../workflows/url/xss.md).
2. On the **domdig** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Cookies (`-c`) | name=value; name2=value2, or JSON, or a readable file path | string | name=value; name2=value2, or JSON, or a readable file path |
| Disable stored XSS check (`-S`) | Tool default | On or off | Passed to tool runner. |
| Disable template injection check (`-T`) | Tool default | On or off | Passed to tool runner. |
| Dry run, crawl only (`-D`) | payloads are sent | On or off | payloads are sent |
| Exclude URLs matching (`-X`) | regex, e.g. .*logout.* | string | regex, e.g. .*logout.* |
| Extra headers (`-E`) | foo=bar, or JSON. These are STATIC values, they are not fuzzed | string | foo=bar, or JSON. These are STATIC values, they are not fuzzed |
| Run Chromium headful (`-l`) | headless. Headful needs a display, which this container does not have | On or off | headless. Headful needs a display, which this container does not have |
| HTTP auth (`-A`) | username:password | string | username:password |
| Login sequence (JSON) (`-s`) | a JSON array of actions, or a readable file path | string | a JSON array of actions, or a readable file path |
| Modes (`-m`) | both. domscan injects into DOM inputs, fuzz injects into the query string and hash | domscan, fuzz | both. domscan injects into DOM inputs, fuzz injects into the query string and hash |
| Seconds per payload (`-x`) | Tool default | int | Passed to tool runner. |
| Payload file (JSON) (`-P`) | domdig's built in set. Custom payloads must call window.___xssSink({0}) rather than alert(1) | path | domdig's built in set. Custom payloads must call window.___xssSink({0}) rather than alert(1) |
| Print XHR/fetch/websocket requests (`-r`) | Tool default | On or off | Passed to tool runner. |
| Proxy (`-p`) | protocol:host:port, where protocol is http or socks5 | string | protocol:host:port, where protocol is http or socks5 |
| Referer (`-R`) | Tool default | string | Passed to tool runner. |
| Do not crawl cross origin frames (`-O`) | Tool default | On or off | Passed to tool runner. |
| Local/session storage (`-g`) | L:foo=bar or S:bar=foo, or JSON | string | L:foo=bar or S:bar=foo, or JSON |
| User agent (`-U`) | Tool default | string | Passed to tool runner. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **domdig** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> domdig sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> domdig fuzzes the query string and the URL hash, so query and fragment vectors are eligible. Cookies (-c) and headers (-E) are static authentication values rather than fuzz targets, and it navigates rather than issuing a POST, so body, header, cookie and path vectors are not eligible for it.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/xss/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/xss/tools` | Signed-in user (api:read) |
| `GET` | `/api/xss/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/xss/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/xss/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/xss/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/xss/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/xss/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `manage_xss` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
