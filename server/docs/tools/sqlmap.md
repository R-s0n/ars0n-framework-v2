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
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Stop at these status codes (`--abort-code`) | 401,403 | string | 401,403 |
| Stop when results are empty (`--abort-on-empty`) | Tool default | On or off | Passed to tool runner. |
| HTTP login (`--auth-cred`) | name:password | string | name:password |
| HTTP login type (`--auth-type`) | Tool default | Basic, Digest, Bearer, NTLM | Passed to tool runner. |
| Read the database version (`--banner`) | Tool default | On or off | Passed to tool runner. |
| Parameters with Base64 values (`--base64`) | Tool default | string | Names with commas between them. |
| Characters for reading data (`--charset`) | 0123456789abcdef | string | Fewer characters mean fewer requests. |
| Check the internet connection first (`--check-internet`) | Tool default | On or off | Passed to tool runner. |
| Send the body in chunks (`--chunked`) | off | On or off | Gets past some web application firewalls. |
| Status code when the answer is true (`--code`) | Tool default | int | Use it when the scan cannot tell a true answer from a false one by itself. |
| Columns to read (`-C`) | Tool default | string | Passed to tool runner. |
| Cookies (`--cookie`) | name=value; name2=value2 | string | Sent with every request. |
| Character between cookies (`--cookie-del`) | ; | string | ; |
| Method for the CSRF token page (`--csrf-method`) | Tool default | string | Passed to tool runner. |
| Name of the CSRF token parameter (`--csrf-token`) | Tool default | string | The scan fetches a new token for each request. |
| Page with the CSRF token (`--csrf-url`) | Tool default | string | Passed to tool runner. |
| Read the current database name (`--current-db`) | Tool default | On or off | Passed to tool runner. |
| Read the current database user (`--current-user`) | Tool default | On or off | Passed to tool runner. |
| Database to read (`-D`) | Tool default | string | Passed to tool runner. |
| Database type (`--dbms`) | found automatically | string | Set it if you know the database, such as MySQL. The scan is then much shorter. |
| Pause between requests (`--delay`) | 0 seconds | float | 0 seconds |
| Do not use statistics to judge the timing (`--disable-stats`) | Tool default | On or off | Passed to tool runner. |
| Domain for data over DNS (`--dns-domain`) | a domain you control, for exfiltration over DNS | string | A domain whose DNS you control. Data is then read through DNS requests. |
| Ignore new cookies from the target (`--drop-set-cookie`) | Tool default | On or off | Passed to tool runner. |
| Read table rows (`--dump`) | off | On or off | Copies real data, possibly personal data. Set the database, table, columns and rows first, and read only what proves the finding. |
| Condition for the rows (`--where`) | id=1 | string | id=1 |
| Encoding of the page (`--encoding`) | Tool default | string | Passed to tool runner. |
| Show the remaining time (`--eta`) | Tool default | On or off | Passed to tool runner. |
| Leave out system databases (`--exclude-sysdbs`) | Tool default | On or off | Passed to tool runner. |
| Always use HTTPS (`--force-ssl`) | Tool default | On or off | Passed to tool runner. |
| List columns (`--columns`) | Tool default | On or off | Passed to tool runner. |
| Read database comments (`--comments`) | Tool default | On or off | Passed to tool runner. |
| Count the rows of tables (`--count`) | Tool default | On or off | Passed to tool runner. |
| List databases (`--dbs`) | Tool default | On or off | Passed to tool runner. |
| List user rights (`--privileges`) | Tool default | On or off | Passed to tool runner. |
| List all databases, tables and columns (`--schema`) | Tool default | On or off | Can take very long. |
| List tables (`--tables`) | Tool default | On or off | Passed to tool runner. |
| List database users (`--users`) | Tool default | On or off | Passed to tool runner. |
| Headers (`-H`) | Name: value | string | Sent with every request. |
| Read data as hex (`--hex`) | Tool default | On or off | Try it if data comes back damaged. |
| Host header (`--host`) | Tool default | string | Passed to tool runner. |
| Read the server name (`--hostname`) | Tool default | On or off | Passed to tool runner. |
| Parameter pollution (`--hpp`) | Tool default | On or off | Splits the payload over several parameters with the same name, which gets past some filters. |
| Use HTTP/2 (`--http2`) | Tool default | On or off | Passed to tool runner. |
| Ignore these status codes (`--ignore-code`) | 401 | string | 401 |
| Do not use the system proxy (`--ignore-proxy`) | Tool default | On or off | Passed to tool runner. |
| Do not follow redirects (`--ignore-redirects`) | always on | On or off | A redirect can lead out of scope. |
| Use large numbers for invalid values (`--invalid-bignum`) | Tool default | On or off | Passed to tool runner. |
| Use logical conditions for invalid values (`--invalid-logical`) | Tool default | On or off | Passed to tool runner. |
| Use random text for invalid values (`--invalid-string`) | Tool default | On or off | Passed to tool runner. |
| Check for database administrator rights (`--is-dba`) | Tool default | On or off | Passed to tool runner. |
| Compare only the length of the response (`--lengths`) | Tool default | On or off | Use it when the scan cannot tell a true answer from a false one by itself. |
| Level (`--level`) | 1. Raising it widens which inputs are tested, but the framework marks its target explicitly so this is not needed for cookies or headers | int | 1 to 5. A higher level tries more payloads and takes much longer. Cookies and headers are tested at every level. |
| First row to read (`--start`) | Tool default | int | Passed to tool runner. |
| Last row to read (`--stop`) | all rows | int | A few rows are enough to prove access. |
| Act as a smartphone (`--mobile`) | Tool default | On or off | Passed to tool runner. |
| Read several bits with each request (`--multi-bit`) | Tool default | On or off | Fewer requests when data is read. |
| Do not cast values (`--no-cast`) | Tool default | On or off | Try it if data comes back empty. |
| Do not escape text in payloads (`--no-escape`) | Tool default | On or off | Passed to tool runner. |
| Open a new connection for each request (`--no-keep-alive`) | Tool default | On or off | Passed to tool runner. |
| Text on the page when the answer is false (`--not-string`) | Tool default | string | Use it when the scan cannot tell a true answer from a false one by itself. |
| Read only the size of responses (`--null-connection`) | Tool default | On or off | Saves bandwidth. Not every server supports it. |
| Turn on all speed options (`-o`) | Tool default | On or off | Passed to tool runner. |
| Operating system of the database (`--os`) | found automatically | string | found automatically |
| Character between parameters (`--param-del`) | & | string | & |
| Skip parameters that match (`--param-exclude`) | regex | string | regex |
| Test only these places (`--param-filter`) | Tool default | string | For example POST or COOKIE. |
| Show database errors (`--parse-errors`) | Tool default | On or off | Passed to tool runner. |
| Payload prefix (`--prefix`) | Tool default | string | Text before each payload. Use it if you know how the query is built. |
| Show proof for each finding (`--proof`) | Tool default | On or off | Passed to tool runner. |
| Proxy (`--proxy`) | http://127.0.0.1:8080 | string | Use an address the sqlmap container can reach. |
| Proxy login (`--proxy-cred`) | name:password | string | name:password |
| Random user agent (`--random-agent`) | Tool default | On or off | Uses the name of a random browser. |
| Give these parameters random values (`--randomize`) | Tool default | string | Use it for values that must be new in each request. |
| Referer (`--referer`) | Tool default | string | Passed to tool runner. |
| Pattern on the page when the answer is true (`--regexp`) | Tool default | string | Use it when the scan cannot tell a true answer from a false one by itself. |
| Retries (`--retries`) | 3 | int | How often a request is repeated after a connection problem. |
| Risk (`--risk`) | 1 | int | 1 to 3. Risk 3 adds OR payloads, which can change every row if the input is used in an UPDATE. |
| Tests between two visits (`--safe-freq`) | Tool default | int | Passed to tool runner. |
| Page to visit between tests (`--safe-url`) | visited periodically to keep a session alive | string | Keeps a session alive that ends after too many errors. |
| Page that shows the result (`--second-url`) | where the result of the injection shows up | string | Use it if the injected value has its effect on another page. |
| Skip parameters (`--skip`) | Tool default | string | Names with commas between them. |
| Skip the quick check (`--skip-heuristics`) | Tool default | On or off | Passed to tool runner. |
| Skip parameters that change nothing (`--skip-static`) | Tool default | On or off | Passed to tool runner. |
| Do not URL encode payloads (`--skip-urlencode`) | Tool default | On or off | Passed to tool runner. |
| Skip the firewall check (`--skip-waf`) | Tool default | On or off | Passed to tool runner. |
| Only test on heuristic positives (`--smart`) | Tool default | On or off | Tests an input only if a quick check looks promising. Much faster, but can miss injections. |
| SQL query to run (`--sql-query`) | the non-interactive form of the SQL shell | string | Runs on the target's database, so use a query that only reads. |
| Text on the page when the answer is true (`--string`) | matched when the query evaluates to true | string | Use it when the scan cannot tell a true answer from a false one by itself. |
| Payload suffix (`--suffix`) | Tool default | string | Text after each payload. Use it if you know how the query is built. |
| Tamper scripts (`--tamper`) | space2comment,between | string | Scripts that change payloads to get past a filter. |
| Table to read (`-T`) | Tool default | string | Passed to tool runner. |
| Techniques (`--technique`) | BEUSTQ | string | B is boolean, E error, U union, S stacked queries, T time and Q inline queries. Leave letters out for a shorter scan. |
| Only these tests (`--test-filter`) | Tool default | string | A word from the payload or the test name, such as ROW. |
| Skip these tests (`--test-skip`) | Tool default | string | A word from the payload or the test name, such as BENCHMARK. |
| Compare only the text of the page (`--text-only`) | Tool default | On or off | Use it when the scan cannot tell a true answer from a false one by itself. |
| Requests at the same time (`--threads`) | 1 | int | 1 to 10. More is faster, but makes time-based tests less reliable. |
| Time limit for the whole run (`--time-limit`) | no limit | float | In seconds. |
| Delay in time-based tests (`--time-sec`) | 5 seconds | int | Raise it for a slow target. |
| Compare the order of answers instead of time (`--timeless`) | Tool default | On or off | Needs HTTP/2. Faster than time-based tests. |
| Request timeout (`--timeout`) | 30 seconds | int | 30 seconds |
| Compare only the page title (`--titles`) | Tool default | On or off | Use it when the scan cannot tell a true answer from a false one by itself. |
| Filler value for UNION (`--union-char`) | NULL | string | NULL |
| Number of columns for UNION (`--union-cols`) | 1-10 | string | 1-10 |
| Table for UNION (`--union-from`) | Tool default | string | Passed to tool runner. |
| Column values for UNION (`--union-values`) | Tool default | string | Passed to tool runner. |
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
