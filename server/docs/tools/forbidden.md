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
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Allow state-changing requests | off | On or off | Lets this tool send POST, PUT, PATCH and DELETE requests. They can create, change and delete data in the application. Turn it on only if you have permission for that. |
| Basic login | Tool default | On or off | Tries common user names and passwords. This can lock accounts. |
| Bearer tokens | Tool default | On or off | Tries empty and invalid tokens. |
| Leave out these page sizes (`-l`) | 1934 | string | In bytes, with commas between them. The size of the normal denial and of the open page are always left out. |
| Cookies (`-b`) | name=value | string | Sent with every request. |
| Detailed output (`-dbg`) | Tool default | On or off | Passed to tool runner. |
| URL encoding | Tool default | On or off | Encodes the host name and the path in different ways. |
| URLs to test | https://example.com/admin | csv | One per line. Only these URLs are tested. |
| Callback URL (`-e`) | https://github.com | string | Used in the header, host, redirect and bearer tests. Set a URL you control to see callbacks. |
| Headers (`-H`) | Name: value | string | Sent with every request. |
| HTTP method (`-f`) | GET | string | GET, HEAD, OPTIONS or TRACE. Other methods need state-changing requests to be allowed. |
| Header injection | Tool default | On or off | Adds client address headers with IP addresses, host names and URLs. |
| Host headers | Tool default | On or off | Sends another host name in headers. |
| Host names in headers | Tool default | On or off | Passed to tool runner. |
| Leave out pages that match (`-i`) | Access Denied | string | A regex for pages that deny access but answer 200. |
| Leave out the query string (`-ip`) | Tool default | On or off | Passed to tool runner. |
| Use PycURL (`-ir`) | Tool default | On or off | Sends unusual requests exactly as they are written. |
| IP addresses in headers | Tool default | On or off | Passed to tool runner. |
| Method override headers | Tool default | On or off | This can change data on the target: it sends POST requests that ask for 45 other methods, such as DELETE. It runs only if state-changing requests are allowed. |
| HTTP methods | Tool default | On or off | This can change data on the target: it sends every method the page says it accepts, often also POST, PUT and DELETE. It runs only if state-changing requests are allowed. |
| URL parsing | Tool default | On or off | Checks if parts of the application read the same URL differently. |
| Page that everyone can open (`-p`) | / | string | The path override tests ask for this page. It must answer with a 2xx status. |
| Path headers | Tool default | On or off | Asks for an open page and names the protected path in headers such as X-Original-URL. |
| Path changes | Tool default | On or off | Adds text before and after the path in every combination. Sends many requests. |
| Path changes, short list | Tool default | On or off | Adds the same text before and after the path. |
| Port headers | Tool default | On or off | Tells the application that the request used another port. |
| HTTP and HTTPS | Tool default | On or off | Asks for the same page over the other protocol. |
| Proxy (`-x`) | http://127.0.0.1:8080 | string | Use an address the Forbidden container can reach. |
| Redirects | Tool default | On or off | Checks if the application redirects to your callback URL. |
| Request timeout (`-rt`) | 60 seconds | int | 60 seconds |
| Scheme headers | Tool default | On or off | Tells the application that the request used HTTP or HTTPS. |
| Pause before each request (`-s`) | Tool default | int | In milliseconds. |
| Status codes to report (`-sc`) | 2xx,3xx | string | 2xx,3xx |
| Requests at the same time (`-th`) | 5 | int | 5 |
| File uploads | Tool default | On or off | This can change data on the target: it tries to write a file named pentest.txt to every folder of the URL. It runs only if state-changing requests are allowed. |
| URLs in headers | Tool default | On or off | Passed to tool runner. |
| User agent (`-a`) | Forbidden/13.4 | string | Forbidden/13.4 |
| Header values to test (`-v`) | Tool default | string | One value, or a file inside the Forbidden container. |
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
