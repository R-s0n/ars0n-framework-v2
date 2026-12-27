---
title: TInjA
type: tool
summary: Template injection on the server and in the browser.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Command injection and SSTI](../workflows/url/cmdi.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-tinja-1` |
| Upstream | https://github.com/Hackmanit/TInjA |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Command injection and SSTI](../workflows/url/cmdi.md).
2. On the **TInjA** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Cookies (`-c`) | name=value | string | Sent with every request, together with the session of this target. |
| Test for client-side injection (`--csti`) | off | On or off | Opens the page in a browser to find injection into AngularJS and similar templates. The scan takes longer. |
| Escape HTML in the report (`--escapereport`) | off | On or off | off |
| Headers (`-H`) | Name: value | string | Sent with every request, together with the session of this target. |
| Longest payload (`--lengthlimit`) | no limit | int | no limit |
| Extra parameters (`-p`) | Tool default | string | Passed to tool runner. |
| Text to show before a finding (`--precedinglength`) | 30 characters | int | 30 characters |
| Proxy certificate (`--proxycertpath`) | /app/wordlists/... | path | Put the file in the framework's wordlists folder and write its path as /app/wordlists/name. |
| Proxy (`--proxyurl`) | http://127.0.0.1:8080 | string | Use an address the TInjA container can reach. |
| Requests per second (`-r`) | no limit | float | no limit |
| Pages that show stored input (`--reflection`) | where a stored injection would show up | string | Use it if the injected value has its effect on another page. |
| Text to show after a finding (`--subsequentlength`) | 30 characters | int | 30 characters |
| Request timeout (`--timeout`) | 15 seconds | int | 15 seconds |
| Use the Chrome user agent (`--useragentchrome`) | off | On or off | The own user agent of TInjA is blocked by some web application firewalls. |
| Detail of the output (`-v`) | 1 | 0, 1, 2 | 1 |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **TInjA** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> TInjA sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> TInjA fingerprints 44 template engines with polyglots, and is the only tool here that finds CLIENT-side template injection, through --csti and a headless browser. It reaches query, body and named headers; it has no flag that fuzzes a cookie, and it does not send a polyglot into a path segment in either its url or its raw mode.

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
