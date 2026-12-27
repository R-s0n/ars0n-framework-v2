---
title: Commix
type: tool
summary: OS command injection detection and exploitation.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Command injection and SSTI](../workflows/url/cmdi.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-commix-1` |
| Upstream | https://github.com/commixproject/commix |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Command injection and SSTI](../workflows/url/cmdi.md).
2. On the **Commix** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Abort on status codes (`--abort-code`) | Tool default | string | Passed to tool runner. |
| Alternative shell (`--alter-shell`) | e.g. Python | string | e.g. Python |
| Predefined answers (`--answers`) | e.g. quit=N,follow=N | string | e.g. quit=N,follow=N |
| HTTP auth credentials (`--auth-cred`) | user:password | string | user:password |
| HTTP auth type (`--auth-type`) | Tool default | Basic, Digest, Bearer | Passed to tool runner. |
| Time-related charset (`--charset`) | Tool default | string | Passed to tool runner. |
| Check internet first (`--check-internet`) | Tool default | On or off | Passed to tool runner. |
| Force codec (`--codec`) | Tool default | string | Passed to tool runner. |
| Cookies (`--cookie`) | name=value; name2=value2. Sent with every request, for authentication. The session tokens the framework already holds and the cookies the vector's recorded request carried are merged in; a cookie vector's own cookie is added and yours of that name is dropped | string | name=value; name2=value2. Sent with every request, for authentication. The session tokens the framework already holds and the cookies the vector's recorded request carried are merged in; a cookie vector's own cookie is added and yours of that name is dropped |
| Cookie delimiter (`--cookie-del`) | Tool default | string | Passed to tool runner. |
| Current user (`--current-user`) | Tool default | On or off | Passed to tool runner. |
| Delay between requests (`--delay`) | Tool default | float | Passed to tool runner. |
| Ignore Set-Cookie (`--drop-set-cookie`) | Tool default | On or off | Passed to tool runner. |
| Failed tries (file-based) (`--failed-tries`) | Tool default | int | Passed to tool runner. |
| Read a file (`--file-read`) | an absolute path on the target | string | an absolute path on the target |
| Force HTTPS (`--force-ssl`) | Tool default | On or off | Passed to tool runner. |
| Headers (`--headers`) | Name: value. Sent with every request, for authentication. commix's -H holds only ONE header, so these are combined into its --headers, which holds all of them | string | Name: value. Sent with every request, for authentication. commix's -H holds only ONE header, so these are combined into its --headers, which holds all of them |
| Host header (`--host`) | Tool default | string | Passed to tool runner. |
| Hostname (`--hostname`) | Tool default | On or off | Passed to tool runner. |
| Ignore status codes (`--ignore-code`) | Tool default | string | Passed to tool runner. |
| Ignore system proxy (`--ignore-proxy`) | Tool default | On or off | Passed to tool runner. |
| Ignore redirects (`--ignore-redirects`) | Always on | On or off | A redirect can lead out of scope. |
| Is the user admin (`--is-admin`) | Tool default | On or off | Passed to tool runner. |
| Is the user root (`--is-root`) | Tool default | On or off | Passed to tool runner. |
| Level (`--level`) | 1. The framework raises this to 2 for a cookie vector, because cookies are untested below it | int | 1. The framework raises this to 2 for a cookie vector, because cookies are untested below it |
| Max output length (`--maxlen`) | 10000 characters | int | 10000 characters |
| Imitate a smartphone (`--mobile`) | Tool default | On or off | Passed to tool runner. |
| Force target OS (`--os`) | detected, and commix asks when it cannot tell | string | detected, and commix asks when it cannot tell |
| Parameter delimiter (`--param-del`) | Tool default | string | Passed to tool runner. |
| Payload prefix (`--prefix`) | Tool default | string | Passed to tool runner. |
| User privileges (`--privileges`) | Tool default | On or off | Passed to tool runner. |
| Proxy (`--proxy`) | Tool default | string | Passed to tool runner. |
| PowerShell version (`--ps-version`) | Tool default | On or off | Passed to tool runner. |
| Random user agent (`--random-agent`) | Tool default | On or off | Passed to tool runner. |
| Referer (`--referer`) | Tool default | string | Passed to tool runner. |
| Retries (`--retries`) | 3 | int | 3 |
| Shellshock module (`--shellshock`) | Tool default | On or off | Passed to tool runner. |
| Skip parameters (`--skip`) | Tool default | string | Passed to tool runner. |
| Skip the arithmetic check (`--skip-calc`) | Tool default | On or off | Passed to tool runner. |
| Skip empty-valued parameters (`--skip-empty`) | Tool default | On or off | Passed to tool runner. |
| Skip heuristic code-injection detection (`--skip-heuristics`) | Tool default | On or off | Passed to tool runner. |
| Skip techniques (`--skip-technique`) | Tool default | string | Passed to tool runner. |
| Skip WAF detection (`--skip-waf`) | Tool default | On or off | Passed to tool runner. |
| Only test on heuristic positives (`--smart`) | Tool default | On or off | Passed to tool runner. |
| Payload suffix (`--suffix`) | Tool default | string | Passed to tool runner. |
| System information (`--sys-info`) | Tool default | On or off | Passed to tool runner. |
| Tamper scripts (`--tamper`) | Tool default | string | Passed to tool runner. |
| Techniques (`--technique`) | all of them. Classic alone is far faster: with the default set commix spends around two minutes per parameter, most of it in the time-based and file-based stages | string | all of them. Classic alone is far faster: with the default set commix spends around two minutes per parameter, most of it in the time-based and file-based stages |
| Only these parameters (`-p`) | set from the vector, so commix does not wander onto parameters the vector never claimed | string | set from the vector, so commix does not wander onto parameters the vector never claimed |
| Threads (`--threads`) | 1, and commix caps it at 10 | int | 1, and commix caps it at 10 |
| Time limit (`--time-limit`) | seconds, for the whole run | int | seconds, for the whole run |
| Time-based delay (`--time-sec`) | Tool default | int | Passed to tool runner. |
| Timeout (`--timeout`) | 30 seconds | int | 30 seconds |
| Server temp directory (`--tmp-path`) | Tool default | string | Passed to tool runner. |
| User agent (`--user-agent`) | Tool default | string | Passed to tool runner. |
| System users (`--users`) | Tool default | On or off | Passed to tool runner. |
| Verbosity (`-v`) | 0 | int | 0 |
| Web root (`--web-root`) | e.g. /var/www | string | e.g. /var/www |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Commix** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> Commix sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> commix reaches query, body, path and cookie inputs, the last only at --level 2, which the framework sets for a cookie vector. Headers are limited to user-agent, referer and host, so custom-header vectors are refused individually rather than scanned and reported clean.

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
