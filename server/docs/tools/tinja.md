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
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Cookies (`-c`) | name=value. These are STATIC values: TInjA has no flag that fuzzes a cookie, so they are purely authentication. The session tokens the framework already holds and the cookies the vector's recorded request carried are merged in | string | name=value. These are STATIC values: TInjA has no flag that fuzzes a cookie, so they are purely authentication. The session tokens the framework already holds and the cookies the vector's recorded request carried are merged in |
| Client-side template injection (`--csti`) | off. Turning it on starts a headless browser, which is what makes TInjA able to find CSTI at all | On or off | off. Turning it on starts a headless browser, which is what makes TInjA able to find CSTI at all |
| Escape HTML in the report (`--escapereport`) | Tool default | On or off | Passed to tool runner. |
| Headers (`-H`) | Name: value. Sent with every request, for authentication. Fuzzing a header is done by the framework naming it to --testheaders | string | Name: value. Sent with every request, for authentication. Fuzzing a header is done by the framework naming it to --testheaders |
| Use HTTP for raw requests (`--http`) | Tool default | On or off | Passed to tool runner. |
| Polyglot length limit (`--lengthlimit`) | 0, unlimited | int | 0, unlimited |
| Extra parameters (`-p`) | Tool default | string | Passed to tool runner. |
| Preceding context length (`--precedinglength`) | 30 characters | int | 30 characters |
| Proxy certificate (`--proxycertpath`) | Tool default | path | Passed to tool runner. |
| Proxy URL (`--proxyurl`) | Tool default | string | Passed to tool runner. |
| Requests per second (`-r`) | 0, unlimited | float | 0, unlimited |
| Reflection URLs (`--reflection`) | where a stored injection would show up | string | where a stored injection would show up |
| Subsequent context length (`--subsequentlength`) | 30 characters | int | 30 characters |
| Timeout (`--timeout`) | 15 seconds | int | 15 seconds |
| Send Chrome's user agent (`--useragentchrome`) | TInjA v1.2.0, which some WAFs block on sight | On or off | TInjA v1.2.0, which some WAFs block on sight |
| Verbosity (`-v`) | 1 | 0, 1, 2 | 1 |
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
