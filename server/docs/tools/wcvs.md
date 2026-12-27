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
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Cachebuster (`--cachebuster`) | cbwcvs | string | cbwcvs |
| Custom cache header (`--cacheheader`) | detected automatically from the response | string | detected automatically from the response |
| Body length difference threshold (`--contentlengthdifference`) | 5000. 0 disables. Low values are prone to false positives | int | 5000. 0 disables. Low values are prone to false positives |
| Content type (`--contenttype`) | application/x-www-form-urlencoded | string | application/x-www-form-urlencoded |
| Do not keep response cookies (`--declineCookies`) | Tool default | On or off | Passed to tool runner. |
| Escape HTML in the report (`--escapejson`) | Tool default | On or off | Passed to tool runner. |
| Test even without a cache (`--force`) | off, and WITHOUT this a URL where no cache or cachebuster was found is not tested at all | On or off | off, and WITHOUT this a URL where no cache or cachebuster was found is not tested at all |
| Header wordlist (`--headerwordlist`) | WCVS's own 2917 headers. The framework also appends the custom headers this target was seen using | path | WCVS's own 2917 headers. The framework also appends the custom headers this target was seen using |
| Hit/miss time threshold (`--hitmissdifference`) | 30 milliseconds | int | 30 milliseconds |
| Ignore status code (`--ignorestatus`) | Tool default | string | Passed to tool runner. |
| Only these tests (`--onlytest`) | all thirteen | deception, cookies, css, forwarding, smuggling, dos, headers, parameters, fatget, cloaking, splitting, pollution, encoding | all thirteen |
| Parameter separator (`--parameterseparator`) | & | string | & |
| Parameter wordlist (`--parameterwordlist`) | WCVS's own 6452 parameters, plus the ones discovered on this target | path | WCVS's own 6452 parameters, plus the ones discovered on this target |
| Use POST (`--post`) | GET. The framework sets this from the vector's method | On or off | GET. The framework sets this from the vector's method |
| Proxy URL (`--proxyurl`) | http://127.0.0.1:8080 | string | http://127.0.0.1:8080 |
| What counts as poisoned (`--reasontypes`) | body,header,status,length. Drop `status` against a target that is rate limited or under load: any 502 or 429 during the scan is then read as a status change and reported as poisoning. Measured, a stressed origin produced nine such findings in one run | body, header, status, length | body,header,status,length. Drop `status` against a target that is rate limited or under load: any 502 or 429 during the scan is then read as a status change and reported as poisoning. Measured, a stressed origin produced nine such findings in one run |
| Additional domains (`--recdomains`) | Tool default | string | Passed to tool runner. |
| Recurse only into (`--recinclude`) | .js .css | string | .js .css |
| Recursion file limit (`--reclimit`) | 0, unlimited | int | 0, unlimited |
| Recursion depth (`--recursivity`) | 0, no recursion. The workflow's own crawlers already produced the URL list | int | 0, no recursion. The workflow's own crawlers already produced the URL list |
| Requests per second (`--reqrate`) | unlimited | float | unlimited |
| Body (`--setbody`) | Tool default | string | Passed to tool runner. |
| Cookies (`--setcookies`) | name=value | string | name=value |
| Headers (`--setheaders`) | Name: value. Sent with every request, for authentication | string | Name: value. Sent with every request, for authentication |
| Query parameters (`--setparameters`) | name=value | string | name=value |
| Skip these tests (`--skiptest`) | none skipped. Note that dos and smuggling send requests designed to break a cache or a front end | deception, cookies, css, forwarding, smuggling, dos, headers, parameters, fatget, cloaking, splitting, pollution, encoding | none skipped. Note that dos and smuggling send requests designed to break a cache or a front end |
| Skip time-based cache detection (`--skiptimebased`) | Tool default | On or off | Passed to tool runner. |
| Skip wordlist cachebuster search (`--skipwordlistcachbuster`) | off. Skipping is faster but a URL whose cachebuster is not the default may then be reported as having no cache | On or off | off. Skipping is faster but a URL whose cachebuster is not the default may then be reported as having no cache |
| Threads (`--threads`) | 20 | int | 20 |
| Timeout (`--timeout`) | 15 seconds | int | 15 seconds |
| Use http for scheme-less URLs (`--usehttp`) | Tool default | On or off | Passed to tool runner. |
| Use a proxy (`--useproxy`) | Tool default | On or off | Passed to tool runner. |
| Send Chrome's user agent (`--useragentchrome`) | WebCacheVulnerabilityScanner v2.0.0, which some WAFs block on sight | On or off | WebCacheVulnerabilityScanner v2.0.0, which some WAFs block on sight |
| Verbosity (`--verbosity`) | 1 | 0, 1, 2 | 1 |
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
