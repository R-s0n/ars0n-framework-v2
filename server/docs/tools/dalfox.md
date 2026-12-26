---
title: Dalfox
type: tool
summary: Parameter analysis and XSS scanning.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Cross-site scripting](../workflows/url/xss.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-dalfox-1` |
| Upstream | https://github.com/hahwul/dalfox |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Cross-site scripting](../workflows/url/xss.md).
2. On the **Dalfox** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Analyse external JS bundles (`--analyze-external-js`) | off, to preserve request budget | On or off | off, to preserve request budget |
| Blind callback URL (`-b`) | no blind payloads sent | string | no blind payloads sent |
| Out of band via interactsh (`--blind-oob`) | off. Empty value uses the public servers, or give a comma separated list | string | off. Empty value uses the public servers, or give a comma separated list |
| Interactsh token (`--blind-oob-secret`) | for a self hosted server | string | for a self hosted server |
| Out of band wait (`--blind-oob-wait`) | 30 seconds, 0 for no end of scan wait | int | 30 seconds, 0 for no end of scan wait |
| Cookies from raw request file (`--cookie-from-raw`) | Tool default | path | Passed to tool runner. |
| Cookies (`--cookies`) | name=value. A cookie vector's own cookie is added alongside these | string | name=value. A cookie vector's own cookie is added alongside these |
| Alert value type (`--custom-alert-type`) | none, meaning the value is used as written | none, str | none, meaning the value is used as written |
| Alert value (`--custom-alert-value`) | 1 | string | 1 |
| Blind payload file (`--custom-blind-xss-payload`) | Tool default | path | Passed to tool runner. |
| Custom payload file (`--custom-payload`) | /app/wordlists/... | path | /app/wordlists/... |
| Debug logging (`--debug`) | Tool default | On or off | Passed to tool runner. |
| Target de-duplication (`--dedup-urls`) | exact | exact, signature, off | exact |
| Deep scan (`--deep-scan`) | stop at the first XSS per parameter | On or off | stop at the first XSS per parameter |
| Delay between requests (`--delay`) | 0 milliseconds | int | 0 milliseconds |
| Report outdated JS libraries (`--detect-outdated-libs`) | off, dalfox reports verified XSS only | On or off | off, dalfox reports verified XSS only |
| Encoders (`-e`) | url,html | none, url, 2url, 3url, 4url, html, htmlpad, base64, unicode, zwsp | url,html |
| Exclude URLs matching (`--exclude-url`) | regex | string | regex |
| Follow redirects (`-F`) | Tool default | On or off | Passed to tool runner. |
| Force WAF type (`--force-waf`) | cloudflare, akamai, modsecurity | string | cloudflare, akamai, modsecurity |
| Headers (`-H`) | Name: value. A header vector's own header is added alongside these | string | Name: value. A header vector's own header is added alongside these |
| Parameter pollution (`--hpp`) | parameters are not duplicated | On or off | parameters are not duplicated |
| Ignore parameters (`--ignore-param`) | Tool default | string | Passed to tool runner. |
| Ignore status codes (`--ignore-return`) | 302,403,404 | string | 302,403,404 |
| Include URLs matching (`--include-url`) | regex | string | regex |
| Injection marker (`--inject-marker`) | unset, and leave it unset. The framework never writes your marker into the request, so setting one makes dalfox report every vector clean after three requests | string | unset, and leave it unset. The framework never writes your marker into the request, so setting one makes dalfox report every vector clean after three requests |
| Skip certificate verification (`--insecure`) | true. Set false to enforce validation | true, false | true. Set false to enforce validation |
| Limit findings (`--limit`) | unlimited. A limit HIDES findings from the framework as well as from the screen. dalfox 3.2.4 marks a target the limit cuts short as incomplete, so the vector is reported incomplete (its findings are kept) | int | unlimited. A limit HIDES findings from the framework as well as from the screen. dalfox 3.2.4 marks a target the limit cuts short as incomplete, so the vector is reported incomplete (its findings are kept) |
| Limit counts which types (`--limit-result-type`) | all | all, v, r, a, i | all |
| Concurrent targets (`--max-concurrent-targets`) | 50 | int | 50 |
| Max payloads per parameter (`--max-payloads-per-param`) | 0, meaning a built in cap of 3000 | int | 0, meaning a built in cap of 3000 |
| Targets per host (`--max-targets-per-host`) | 100 | int | 100 |
| Parameter wordlist (`-W`) | /app/wordlists/... | path | /app/wordlists/... |
| On session loss (`--on-session-loss`) | abort, and the target is reported incomplete rather than clean | abort, continue | abort, and the target is reported incomplete rather than clean |
| Only custom payloads (`--only-custom-payload`) | the built in catalog is used as well | On or off | the built in catalog is used as well |
| Discovery only (`--only-discovery`) | discovery is followed by scanning | On or off | discovery is followed by scanning |
| Only these finding types (`--only-poc`) | all types stored | v, r, a, i | all types stored |
| Out of scope domains (`--out-of-scope`) | supports wildcards, e.g. *.dev.example.com | string | supports wildcards, e.g. *.dev.example.com |
| Out of scope file (`--out-of-scope-file`) | Tool default | path | Passed to tool runner. |
| Proof of concept format (`--poc-type`) | plain | plain, curl, httpie, http-request | plain |
| Proxy (`--proxy`) | http://127.0.0.1:8080 or socks5://... | string | http://127.0.0.1:8080 or socks5://... |
| Rate limit (`--rate-limit`) | 0, unlimited. Requests per second across all workers | int | 0, unlimited. Requests per second across all workers |
| Remote payload sets (`--remote-payloads`) | none fetched | portswigger, payloadbox | none fetched |
| Remote parameter wordlists (`--remote-wordlists`) | none fetched | burp, assetnote | none fetched |
| Retries (`--retries`) | 0. HTTP 429 is always retried regardless | int | 0. HTTP 429 is always retried regardless |
| Retry backoff (`--retry-delay`) | 1000 milliseconds, doubling | int | 1000 milliseconds, doubling |
| Also scan body vectors | off. dalfox reaches body vectors but does not spend its budget there by default | On or off | off. dalfox reaches body vectors but does not spend its budget there by default |
| Also scan cookie vectors | off. Cookie vectors here are the browser's own jar, and 18 of them aborted on a 401 preflight | On or off | off. Cookie vectors here are the browser's own jar, and 18 of them aborted on a 401 preflight |
| Also scan header vectors | off. Header vectors here are almost all Authorization, which is a credential rather than an input | On or off | off. Header vectors here are almost all Authorization, which is a credential rather than an input |
| Injection stage cap (`--scan-timeout`) | 0, disabled. Caps only the injection stage, not discovery or mining. dalfox 3.2.4 marks a target this cap cuts short as incomplete, so the vector is reported incomplete (its findings are kept) | int | 0, disabled. Caps only the injection stage, not discovery or mining. dalfox 3.2.4 marks a target this cap cuts short as incomplete, so the vector is reported incomplete (its findings are kept) |
| Session alive regex (`--session-check`) | unset. Supplying credentials enables the built in heuristics on their own | string | unset. Supplying credentials enables the built in heuristics on their own |
| Session check URL (`--session-check-url`) | the scan target is probed | string | the scan target is probed |
| Skip DOM XSS AST analysis (`--skip-ast-analysis`) | inline scripts are analysed, producing [A] findings | On or off | inline scripts are analysed, producing [A] findings |
| Skip discovery (`--skip-discovery`) | Tool default | On or off | Passed to tool runner. |
| Skip all mining (`--skip-mining`) | Tool default | On or off | Passed to tool runner. |
| Skip dictionary mining (`--skip-mining-dict`) | Tool default | On or off | Passed to tool runner. |
| Skip DOM name mining (`--skip-mining-dom`) | this does NOT disable DOM XSS analysis. Use Skip DOM XSS AST analysis for that | On or off | this does NOT disable DOM XSS analysis. Use Skip DOM XSS AST analysis for that |
| Skip cookie reflection checks (`--skip-reflection-cookie`) | cookies are checked. Turning this off blinds cookie vectors | On or off | cookies are checked. Turning this off blinds cookie vectors |
| Skip header reflection checks (`--skip-reflection-header`) | headers are checked. Turning this off blinds header vectors | On or off | headers are checked. Turning this off blinds header vectors |
| Skip path reflection checks (`--skip-reflection-path`) | path segments are checked. Turning this off blinds path vectors | On or off | path segments are checked. Turning this off blinds path vectors |
| Skip fingerprint probe (`--skip-waf-probe`) | a provocation request is sent | On or off | a provocation request is sent |
| Skip XSS scanning (`--skip-xss-scanning`) | scanning runs | On or off | scanning runs |
| Stored XSS mode (`--sxss`) | Tool default | On or off | Passed to tool runner. |
| Stored XSS check method (`--sxss-method`) | GET | string | GET |
| Stored XSS re-checks (`--sxss-retries`) | 3 | int | 3 |
| Stored XSS check URL (`--sxss-url`) | auto detected from form discovery | string | auto detected from form discovery |
| Request timeout (`--timeout`) | 10 seconds | int | 10 seconds |
| User agent (`--user-agent`) | Tool default | string | Passed to tool runner. |
| Bypass mode (`--waf-bypass`) | auto | auto, force, off | auto |
| Adaptive evasion (`--waf-evasion`) | pacing hints still apply on detection | On or off | pacing hints still apply on detection |
| Minimum fingerprint confidence (`--waf-min-confidence`) | 0.3 | float | 0.3 |
| Workers (`--workers`) | 50 | int | 50 |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Dalfox** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> Dalfox sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/xss/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/xss/tools` | Signed-in user (api:read) |
| `GET` | `/api/xss/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/xss/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/xss/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/xss/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/xss/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/xss/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `manage_xss` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
