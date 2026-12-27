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
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Cookies (`-c`) | name=value; name2=value2, or JSON, or a readable file path | string | Sent with every page. JSON or the path of a file inside the container also works. |
| Skip the stored XSS check (`-S`) | off | On or off | off |
| Skip the template injection check (`-T`) | off | On or off | off |
| Leave out URLs that match (`-X`) | .*logout.* | string | A regular expression. |
| Extra headers (`-E`) | foo=bar | string | Sent with every request. JSON also works. The values are not tested. |
| HTTP login (`-A`) | username:password | string | username:password |
| Steps before the scan (`-s`) | JSON | string | Actions such as a login, as a JSON list or the path of a file inside the container. |
| Modes (`-m`) | both | domscan, fuzz | Domscan fills in the inputs on the page. Fuzz tests the query string and the fragment, so the scan needs it. |
| Time for each payload (`-x`) | Tool default | int | In seconds. Raise it if the page is slow. |
| Payload file (`-P`) | the built-in payloads | path | A JSON file. Payloads must call window.___xssSink({0}) instead of alert(1). Put the file in the framework's wordlists folder and write its path as /app/wordlists/name. |
| Show the requests of the page (`-r`) | off | On or off | Adds the XHR, fetch and WebSocket requests to the output. |
| Proxy (`-p`) | http:127.0.0.1:8080 | string | As protocol:host:port. The protocol is http or socks5. |
| Referer (`-R`) | Tool default | string | Passed to tool runner. |
| Leave out frames from other sites (`-O`) | off | On or off | off |
| Local and session storage (`-g`) | L:name=value | string | Use S: for session storage. JSON also works. |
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
