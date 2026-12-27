---
title: sqlmap
type: tool
summary: SQL injection detection and database takeover.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: SQL and NoSQL injection](../workflows/url/sqli.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-sqlmap-1` |
| Upstream | https://github.com/sqlmapproject/sqlmap |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: SQL and NoSQL injection](../workflows/url/sqli.md).
2. On the **sqlmap** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Abort on status codes (`--abort-code`) | Tool default | string | Passed to tool runner. |
| Abort on empty results (`--abort-on-empty`) | Tool default | On or off | Passed to tool runner. |
| HTTP auth credentials (`--auth-cred`) | name:password | string | name:password |
| HTTP auth type (`--auth-type`) | Tool default | Basic, Digest, Bearer, NTLM | Passed to tool runner. |
| DBMS banner (`--banner`) | Tool default | On or off | Passed to tool runner. |
| Base64-encoded parameters (`--base64`) | Tool default | string | Passed to tool runner. |
| Character set (`--charset`) | Tool default | string | Passed to tool runner. |
| Check internet connectivity (`--check-internet`) | Tool default | On or off | Passed to tool runner. |
| Chunked transfer encoding (`--chunked`) | off. A known way past some WAFs | On or off | off. A known way past some WAFs |
| True status code (`--code`) | Tool default | int | Passed to tool runner. |
| Column (`-C`) | Tool default | string | Passed to tool runner. |
| Cookies (`--cookie`) | name=value; name2=value2. The target cookie of a cookie vector is added and marked alongside these | string | name=value; name2=value2. The target cookie of a cookie vector is added and marked alongside these |
| Cookie delimiter (`--cookie-del`) | Tool default | string | Passed to tool runner. |
| CSRF token method (`--csrf-method`) | Tool default | string | Passed to tool runner. |
| CSRF token parameter (`--csrf-token`) | Tool default | string | Passed to tool runner. |
| CSRF token URL (`--csrf-url`) | Tool default | string | Passed to tool runner. |
| Current database (`--current-db`) | Tool default | On or off | Passed to tool runner. |
| Current user (`--current-user`) | Tool default | On or off | Passed to tool runner. |
| Database (`-D`) | Tool default | string | Passed to tool runner. |
| Force DBMS (`--dbms`) | detected automatically | string | detected automatically |
| Delay between requests (`--delay`) | 0 seconds | float | 0 seconds |
| Disable statistical model (`--disable-stats`) | Tool default | On or off | Passed to tool runner. |
| Out-of-band DNS domain (`--dns-domain`) | a domain you control, for exfiltration over DNS | string | a domain you control, for exfiltration over DNS |
| Ignore Set-Cookie (`--drop-set-cookie`) | Tool default | On or off | Passed to tool runner. |
| Dump table entries (`--dump`) | off. Scope a dump with Database, Table, Column and Rows to avoid pulling personal data you did not need | On or off | off. Scope a dump with Database, Table, Column and Rows to avoid pulling personal data you did not need |
| Dump WHERE clause (`--where`) | Tool default | string | Passed to tool runner. |
| Response encoding (`--encoding`) | Tool default | string | Passed to tool runner. |
| Show ETA (`--eta`) | Tool default | On or off | Passed to tool runner. |
| Exclude system databases (`--exclude-sysdbs`) | Tool default | On or off | Passed to tool runner. |
| Force HTTPS (`--force-ssl`) | Tool default | On or off | Passed to tool runner. |
| List columns (`--columns`) | Tool default | On or off | Passed to tool runner. |
| Include DB comments (`--comments`) | Tool default | On or off | Passed to tool runner. |
| Count entries (`--count`) | Tool default | On or off | Passed to tool runner. |
| List databases (`--dbs`) | Tool default | On or off | Passed to tool runner. |
| List privileges (`--privileges`) | Tool default | On or off | Passed to tool runner. |
| List the whole schema (`--schema`) | Tool default | On or off | Passed to tool runner. |
| List tables (`--tables`) | Tool default | On or off | Passed to tool runner. |
| List users (`--users`) | Tool default | On or off | Passed to tool runner. |
| Headers (`-H`) | Name: value. The target header of a header vector is added and marked alongside these | string | Name: value. The target header of a header vector is added and marked alongside these |
| Hex-encode during retrieval (`--hex`) | Tool default | On or off | Passed to tool runner. |
| Host header (`--host`) | Tool default | string | Passed to tool runner. |
| Server hostname (`--hostname`) | Tool default | On or off | Passed to tool runner. |
| Parameter pollution (`--hpp`) | Tool default | On or off | Passed to tool runner. |
| HTTP/2 (`--http2`) | Tool default | On or off | Passed to tool runner. |
| Ignore status codes (`--ignore-code`) | Tool default | string | Passed to tool runner. |
| Ignore system proxy (`--ignore-proxy`) | Tool default | On or off | Passed to tool runner. |
| Ignore redirects (`--ignore-redirects`) | Always on | On or off | A redirect can lead out of scope. |
| Invalidate with big numbers (`--invalid-bignum`) | Tool default | On or off | Passed to tool runner. |
| Invalidate with logic (`--invalid-logical`) | Tool default | On or off | Passed to tool runner. |
| Invalidate with strings (`--invalid-string`) | Tool default | On or off | Passed to tool runner. |
| Is the user a DBA (`--is-dba`) | Tool default | On or off | Passed to tool runner. |
| Compare response lengths (`--lengths`) | Tool default | On or off | Passed to tool runner. |
| Level (`--level`) | 1. Raising it widens which inputs are tested, but the framework marks its target explicitly so this is not needed for cookies or headers | int | 1. Raising it widens which inputs are tested, but the framework marks its target explicitly so this is not needed for cookies or headers |
| First row (`--start`) | Tool default | int | Passed to tool runner. |
| Last row (`--stop`) | all rows. Setting this is the difference between proving access and copying a table | int | all rows. Setting this is the difference between proving access and copying a table |
| Imitate a smartphone (`--mobile`) | Tool default | On or off | Passed to tool runner. |
| Multi-bit inference (`--multi-bit`) | Tool default | On or off | Passed to tool runner. |
| No payload casting (`--no-cast`) | Tool default | On or off | Passed to tool runner. |
| No string escaping (`--no-escape`) | Tool default | On or off | Passed to tool runner. |
| Disable keep-alive (`--no-keep-alive`) | Tool default | On or off | Passed to tool runner. |
| False string (`--not-string`) | Tool default | string | Passed to tool runner. |
| Null connection (`--null-connection`) | Tool default | On or off | Passed to tool runner. |
| Turn on all optimisations (`-o`) | Tool default | On or off | Passed to tool runner. |
| Force OS (`--os`) | Tool default | string | Passed to tool runner. |
| Parameter delimiter (`--param-del`) | Tool default | string | Passed to tool runner. |
| Exclude parameters (regex) (`--param-exclude`) | Tool default | string | Passed to tool runner. |
| Filter parameters by place (`--param-filter`) | Tool default | string | Passed to tool runner. |
| Parse DBMS errors from responses (`--parse-errors`) | Tool default | On or off | Passed to tool runner. |
| Payload prefix (`--prefix`) | Tool default | string | Passed to tool runner. |
| Include proof in output (`--proof`) | Tool default | On or off | Passed to tool runner. |
| Proxy (`--proxy`) | http://127.0.0.1:8080 | string | http://127.0.0.1:8080 |
| Proxy credentials (`--proxy-cred`) | Tool default | string | Passed to tool runner. |
| Random user agent (`--random-agent`) | Tool default | On or off | Passed to tool runner. |
| Randomise parameter values (`--randomize`) | Tool default | string | Passed to tool runner. |
| Referer (`--referer`) | Tool default | string | Passed to tool runner. |
| True regexp (`--regexp`) | Tool default | string | Passed to tool runner. |
| Retries (`--retries`) | 3 | int | 3 |
| Risk (`--risk`) | 1. Risk 3 includes OR payloads, which can match every row of a table | int | 1. Risk 3 includes OR payloads, which can match every row of a table |
| Safe URL frequency (`--safe-freq`) | Tool default | int | Passed to tool runner. |
| Safe URL (`--safe-url`) | visited periodically to keep a session alive | string | visited periodically to keep a session alive |
| Second-order URL (`--second-url`) | where the result of the injection shows up | string | where the result of the injection shows up |
| Skip parameters (`--skip`) | Tool default | string | Passed to tool runner. |
| Skip heuristic detection (`--skip-heuristics`) | Tool default | On or off | Passed to tool runner. |
| Skip static parameters (`--skip-static`) | Tool default | On or off | Passed to tool runner. |
| Skip URL encoding (`--skip-urlencode`) | Tool default | On or off | Passed to tool runner. |
| Skip WAF detection (`--skip-waf`) | Tool default | On or off | Passed to tool runner. |
| Only test on heuristic positives (`--smart`) | Tool default | On or off | Passed to tool runner. |
| SQL query (`--sql-query`) | the non-interactive form of the SQL shell | string | the non-interactive form of the SQL shell |
| True string (`--string`) | matched when the query evaluates to true | string | matched when the query evaluates to true |
| Payload suffix (`--suffix`) | Tool default | string | Passed to tool runner. |
| Tamper scripts (`--tamper`) | e.g. space2comment,between | string | e.g. space2comment,between |
| Table (`-T`) | Tool default | string | Passed to tool runner. |
| Techniques (`--technique`) | BEUSTQ, meaning all: Boolean, Error, Union, Stacked, Time, inline Query | string | BEUSTQ, meaning all: Boolean, Error, Union, Stacked, Time, inline Query |
| Only these tests (`--test-filter`) | Tool default | string | Passed to tool runner. |
| Skip these tests (`--test-skip`) | Tool default | string | Passed to tool runner. |
| Compare text only (`--text-only`) | Tool default | On or off | Passed to tool runner. |
| Threads (`--threads`) | 1. sqlmap caps this at 10 | int | 1. sqlmap caps this at 10 |
| Time limit (`--time-limit`) | seconds, for the whole run | float | seconds, for the whole run |
| Time-based delay (`--time-sec`) | 5 seconds | int | 5 seconds |
| Timeless technique (`--timeless`) | Tool default | On or off | Passed to tool runner. |
| Timeout (`--timeout`) | 30 seconds | int | 30 seconds |
| Compare titles only (`--titles`) | Tool default | On or off | Passed to tool runner. |
| UNION character (`--union-char`) | NULL | string | NULL |
| UNION columns (`--union-cols`) | e.g. 1-10 | string | e.g. 1-10 |
| UNION FROM table (`--union-from`) | Tool default | string | Passed to tool runner. |
| UNION values (`--union-values`) | Tool default | string | Passed to tool runner. |
| User agent (`--user-agent`) | Tool default | string | Passed to tool runner. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **sqlmap** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> sqlmap sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/sqli/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/sqli/tools` | Signed-in user (api:read) |
| `GET` | `/api/sqli/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/sqli/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/sqli/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/sqli/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/sqli/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/sqli/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `manage_sqli` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
