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
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Stop at these status codes (`--abort-code`) | 401,403 | string | 401,403 |
| Other shell to use (`--alter-shell`) | Python | string | Python |
| Answers to questions (`--answers`) | quit=N,follow=N | string | quit=N,follow=N |
| HTTP login (`--auth-cred`) | user:password | string | user:password |
| HTTP login type (`--auth-type`) | Tool default | Basic, Digest, Bearer | Passed to tool runner. |
| Characters for reading data (`--charset`) | 0123456789abcdef | string | For time-based tests. Fewer characters mean fewer requests. |
| Check the internet connection first (`--check-internet`) | Tool default | On or off | Passed to tool runner. |
| Character encoding (`--codec`) | ascii | string | ascii |
| Cookies (`--cookie`) | name=value; name2=value2 | string | Sent with every request, together with the session of this target. |
| Character between cookies (`--cookie-del`) | Tool default | string | Passed to tool runner. |
| Read the current system user (`--current-user`) | Tool default | On or off | Passed to tool runner. |
| Pause between requests (`--delay`) | Tool default | float | In seconds. |
| Ignore new cookies from the target (`--drop-set-cookie`) | Tool default | On or off | Passed to tool runner. |
| Failed attempts before the file-based test stops (`--failed-tries`) | Tool default | int | Passed to tool runner. |
| File to read from the target (`--file-read`) | /etc/hostname | string | An absolute path. |
| Always use HTTPS (`--force-ssl`) | Tool default | On or off | Passed to tool runner. |
| Headers (`--headers`) | Name: value | string | Sent with every request, together with the session of this target. |
| Host header (`--host`) | Tool default | string | Passed to tool runner. |
| Read the server name (`--hostname`) | Tool default | On or off | Passed to tool runner. |
| Ignore these status codes (`--ignore-code`) | 401 | string | 401 |
| Do not use the system proxy (`--ignore-proxy`) | Tool default | On or off | Passed to tool runner. |
| Do not follow redirects (`--ignore-redirects`) | always on | On or off | A redirect can lead out of scope. |
| Check for administrator rights (`--is-admin`) | Tool default | On or off | Passed to tool runner. |
| Check for root rights (`--is-root`) | Tool default | On or off | Passed to tool runner. |
| Level (`--level`) | 1 | int | 1 to 3. Cookie vectors use at least 2 and header vectors use 3. |
| Longest output to read (`--maxlen`) | 10000 characters | int | 10000 characters |
| Act as a smartphone (`--mobile`) | Tool default | On or off | Passed to tool runner. |
| Operating system of the target (`--os`) | found automatically | string | found automatically |
| Character between parameters (`--param-del`) | Tool default | string | Passed to tool runner. |
| Payload prefix (`--prefix`) | Tool default | string | Text before each payload. |
| List user rights (`--privileges`) | Tool default | On or off | Passed to tool runner. |
| Proxy (`--proxy`) | http://127.0.0.1:8080 | string | Use an address the Commix container can reach. |
| Read the PowerShell version (`--ps-version`) | Tool default | On or off | Passed to tool runner. |
| Random user agent (`--random-agent`) | Tool default | On or off | Uses the name of a random browser. |
| Referer (`--referer`) | Tool default | string | Passed to tool runner. |
| Retries (`--retries`) | 3 | int | How often a request is repeated after a connection problem. |
| Test for Shellshock (`--shellshock`) | Tool default | On or off | Passed to tool runner. |
| Skip these parameters (`--skip`) | Tool default | string | Passed to tool runner. |
| Skip the calculation check (`--skip-calc`) | Tool default | On or off | Passed to tool runner. |
| Skip parameters without a value (`--skip-empty`) | Tool default | On or off | Passed to tool runner. |
| Skip the quick check (`--skip-heuristics`) | Tool default | On or off | Passed to tool runner. |
| Leave out these techniques (`--skip-technique`) | Tool default | string | Passed to tool runner. |
| Skip the firewall check (`--skip-waf`) | Tool default | On or off | Passed to tool runner. |
| Only test on heuristic positives (`--smart`) | Tool default | On or off | Tests an input only if a quick check looks promising. Faster, but can miss injections. |
| Payload suffix (`--suffix`) | Tool default | string | Text after each payload. |
| Read system information (`--sys-info`) | Tool default | On or off | Passed to tool runner. |
| Tamper scripts (`--tamper`) | Tool default | string | Scripts that change payloads to get past a filter. |
| Techniques (`--technique`) | all | string | The letters C (classic), E (evaluation), T (time) and F (file). All of them take about two minutes for each parameter. C alone is much faster. |
| Test only these parameters (`-p`) | the parameters of the vector | string | the parameters of the vector |
| Requests at the same time (`--threads`) | 1 | int | 1 to 10. |
| Time limit for the whole run (`--time-limit`) | no limit | int | In seconds. |
| Delay in time-based tests (`--time-sec`) | Tool default | int | In seconds. Raise it for a slow target. |
| Request timeout (`--timeout`) | 30 seconds | int | 30 seconds |
| Temporary folder on the server (`--tmp-path`) | Tool default | string | An absolute path, used by the file-based tests. |
| User agent (`--user-agent`) | Tool default | string | Passed to tool runner. |
| List system users (`--users`) | Tool default | On or off | Passed to tool runner. |
| Detail of the output (`-v`) | 0 | int | 0 |
| Web folder on the server (`--web-root`) | /var/www | string | /var/www |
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
