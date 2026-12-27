---
title: WCVS
type: tool
summary: Web cache poisoning through unkeyed headers and parameters.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Web cache poisoning](../workflows/url/cache.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-wcvs-1` |
| Upstream | https://github.com/Hackmanit/Web-Cache-Vulnerability-Scanner |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Web cache poisoning](../workflows/url/cache.md).
2. On the **WCVS** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Name of the cachebuster parameter (`--cachebuster`) | cbwcvs | string | The parameter that keeps a test away from other visitors. |
| Cache header (`--cacheheader`) | found automatically | string | The response header that shows a cache hit. |
| Change in page size that counts (`--contentlengthdifference`) | 5000 bytes | int | 0 turns this check off. A low value gives more false results. |
| Content type (`--contenttype`) | application/x-www-form-urlencoded | string | application/x-www-form-urlencoded |
| Ignore cookies from the target (`--declineCookies`) | Tool default | On or off | Passed to tool runner. |
| Escape HTML in the report (`--escapejson`) | Tool default | On or off | Passed to tool runner. |
| Test without a cache too (`--force`) | off | On or off | Otherwise a URL is skipped if no cache is found. |
| Header word list (`--headerwordlist`) | the built-in list | path | Custom headers seen on this target are added. Put the file in the framework's wordlists folder and write its path as /app/wordlists/name. |
| Time between cache hit and miss (`--hitmissdifference`) | 30 milliseconds | int | A smaller difference counts as no cache. |
| Ignore this status code (`--ignorestatus`) | Tool default | string | Passed to tool runner. |
| Run only these tests (`--onlytest`) | all | deception, cookies, css, forwarding, smuggling, dos, headers, parameters, fatget, cloaking, splitting, pollution, encoding | all |
| Character between parameters (`--parameterseparator`) | & | string | & |
| Parameter word list (`--parameterwordlist`) | the built-in list | path | Parameters found on this target are added. Put the file in the framework's wordlists folder and write its path as /app/wordlists/name. |
| Use POST (`--post`) | from the vector | On or off | from the vector |
| Proxy (`--proxyurl`) | http://127.0.0.1:8080 | string | Used if "Use the proxy" is on. Use an address the scanner container can reach. |
| What counts as poisoned (`--reasontypes`) | body,header,status,length | body, header, status, length | Leave out status if the target is slow or limits requests. An error answer is otherwise reported as a finding. |
| Other domains to follow (`--recdomains`) | Tool default | string | Passed to tool runner. |
| Follow only links with (`--recinclude`) | .js .css | string | .js .css |
| Most links to follow (`--reclimit`) | no limit | int | no limit |
| Depth for following links (`--recursivity`) | 0 | int | 0 tests only the known URLs, which the crawlers have already found. |
| Requests per second (`--reqrate`) | no limit | float | no limit |
| Body (`--setbody`) | Tool default | string | Passed to tool runner. |
| Cookies (`--setcookies`) | name=value | string | Sent with every request. |
| Headers (`--setheaders`) | Name: value | string | Sent with every request. |
| Query parameters (`--setparameters`) | name=value | string | Sent with every request. |
| Leave out these tests (`--skiptest`) | none | deception, cookies, css, forwarding, smuggling, dos, headers, parameters, fatget, cloaking, splitting, pollution, encoding | The tests dos and smuggling can disturb a cache or a web server. Leave them out for a fragile target. |
| Do not use time to find a cache (`--skiptimebased`) | off | On or off | off |
| Try only the standard cachebuster (`--skipwordlistcachbuster`) | off | On or off | Faster, but a cache can be missed. |
| Requests at the same time (`--threads`) | 20 | int | 20 |
| Request timeout (`--timeout`) | 15 seconds | int | 15 seconds |
| Use HTTP for URLs without a protocol (`--usehttp`) | Tool default | On or off | Passed to tool runner. |
| Use the proxy (`--useproxy`) | off | On or off | off |
| Use the Chrome user agent (`--useragentchrome`) | off | On or off | The own user agent of the scanner is blocked by some web application firewalls. |
| Detail of the output (`--verbosity`) | 1 | 0, 1, 2 | 1 |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **WCVS** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> WCVS sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> A cache scan tests a URL rather than a parameter, so vectors that share a URL are scanned once between them. WCVS finds unkeyed inputs from its own wordlists, to which the framework appends the header and parameter names this target was actually seen using.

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
