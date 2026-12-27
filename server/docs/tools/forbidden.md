---
title: Forbidden
type: tool
summary: 4xx bypasses through protocols, methods and malformed requests.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: 403 and access bypass](../workflows/url/access-bypass.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-forbidden-1` |
| Upstream | https://github.com/ivan-sincek/forbidden |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: 403 and access bypass](../workflows/url/access-bypass.md).
2. On the **Forbidden** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Allow state-changing requests (THIS WRITES TO THE TARGET): lets this tool send POST, PUT, PATCH, DELETE and method-override requests. Those CREATE, CHANGE and DELETE data in the application you are scanning. A measured run with these on created 24 rows in a live target. Leave it off unless you have permission to write. | Tool default | On or off | Passed to tool runner. |
| Basic authentication | Tool default | On or off | Passed to tool runner. |
| Bearer authentication | Tool default | On or off | Passed to tool runner. |
| Extra content lengths to filter out ("initial", this target's denial, and "path", the accessible page, are always sent) (`-l`) | 1934 | string | 1934 |
| Cookie (`-b`) | Tool default | string | Passed to tool runner. |
| Debug output (`-dbg`) | Tool default | On or off | Passed to tool runner. |
| Encodings | Tool default | On or off | Passed to tool runner. |
| URLs to test (one per line) | https://target/admin | csv | https://target/admin |
| Collaborator URL for host-override and redirect tests (`-e`) | https://github.com | string | https://github.com |
| Extra header (`-H`) | Authorization: Bearer ... | string | Authorization: Bearer ... |
| Force HTTP method (GET, HEAD, OPTIONS or TRACE unless state-changing requests are allowed) (`-f`) | GET | string | GET |
| Header injection | Tool default | On or off | Passed to tool runner. |
| Host override headers | Tool default | On or off | Passed to tool runner. |
| Host values in headers | Tool default | On or off | Passed to tool runner. |
| Regex filtering out fake 200s (`-i`) | Access Denied | string | Access Denied |
| Ignore the query string and fragment (`-ip`) | Tool default | On or off | Passed to tool runner. |
| Use PycURL rather than Requests (`-ir`) | Tool default | On or off | Passed to tool runner. |
| IP values in headers | Tool default | On or off | Passed to tool runner. |
| Method override headers. WRITES TO THE TARGET: it smuggles 45 verbs, DELETE, MOVE and MKCOL among them, through _method query parameters, override headers and a request body, and its third record set hardcodes POST so forcing a method does not stop it. Skipped unless state-changing requests are allowed. | Tool default | On or off | Passed to tool runner. |
| HTTP methods. WRITES TO THE TARGET: it sends every method the endpoint's own OPTIONS Allow header advertises, which on a typical application includes POST, PUT, PATCH and DELETE. Skipped unless state-changing requests are allowed. | Tool default | On or off | Passed to tool runner. |
| Parser confusion | Tool default | On or off | Passed to tool runner. |
| Accessible path the path-override tests request (defaults to the site root, which is what lets their results be compared against it) (`-p`) | / | string | / |
| Path override headers (X-Original-URL and friends) | Tool default | On or off | Passed to tool runner. |
| Path mutations (cluster bomb) | Tool default | On or off | Passed to tool runner. |
| Path mutations (battering ram) | Tool default | On or off | Passed to tool runner. |
| Port override headers | Tool default | On or off | Passed to tool runner. |
| Protocols (http/https downgrade and upgrade) | Tool default | On or off | Passed to tool runner. |
| Proxy (`-x`) | Tool default | string | Passed to tool runner. |
| Redirects | Tool default | On or off | Passed to tool runner. |
| Request timeout (s) (`-rt`) | 60 | int | 60 |
| Scheme override headers | Tool default | On or off | Passed to tool runner. |
| Sleep before each request (ms) (`-s`) | Tool default | int | Passed to tool runner. |
| Status codes to include (`-sc`) | 2xx,3xx | string | 2xx,3xx |
| Threads (`-th`) | 5 | int | 5 |
| Uploads. WRITES TO THE TARGET: it sends PUT /pentest.txt with the body "pentest" once for every directory in the URL path. This writes a file to the target and is not a read at all. Skipped unless state-changing requests are allowed. | Tool default | On or off | Passed to tool runner. |
| URL values in headers | Tool default | On or off | Passed to tool runner. |
| User-Agent (`-a`) | Forbidden/13.4 | string | Forbidden/13.4 |
| Header values to test (file or single value) (`-v`) | Tool default | string | Passed to tool runner. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Forbidden** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> Forbidden sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> Forbidden takes ONE URL per run and works through the test families you select. It is built on PycURL so it can send request forms the Python standard library refuses to build, which is what makes its parser and protocol tests worth having. THREE of its families are off by default because they write: methods sends whatever OPTIONS advertises, method-overrides smuggles 45 verbs and hardcodes a POST body, and uploads sends PUT /pentest.txt into every directory of the path. Turn on "Allow state-changing requests (THIS WRITES TO THE TARGET)" to include them. Its false positive controls are the ones that matter: the ignore regex and the content length filter both remove a 200 that is really a denial page, and the framework always supplies two lengths, the original denial's and the accessible page's, because two of its three path override record sets request a URL that is not the endpoint under test and their ordinary responses were otherwise reported as bypasses of it. Its host-override, redirect and parser tests send requests referencing an EXTERNAL collaborator URL, which defaults to github.com unless you set your own.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/access-bypass/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/access-bypass/tools` | Signed-in user (api:read) |
| `GET` | `/api/access-bypass/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/access-bypass/{scope_target_id}/candidate-endpoints` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/access-bypass/{scope_target_id}/denied-endpoints` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/access-bypass/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/access-bypass/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/access-bypass/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |

**AI assistant:** Call `manage_access_bypass` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
