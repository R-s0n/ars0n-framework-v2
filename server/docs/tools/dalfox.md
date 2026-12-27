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
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Analyze external JavaScript files (`--analyze-external-js`) | off | On or off | Also checks linked script files for DOM XSS. Costs one request for each file. |
| Blind callback URL (`-b`) | none | string | Your callback address for blind XSS, such as an XSS Hunter URL. Without it no blind payload is sent. |
| Blind XSS through Interactsh (`--blind-oob`) | off | string | Catches blind XSS with an Interactsh server. Enter the server address, or several with commas between them. |
| Interactsh token (`--blind-oob-secret`) | for a self hosted server | string | Only for your own Interactsh server. |
| Wait for blind XSS callbacks (`--blind-oob-wait`) | 30 seconds | int | How long the scan waits at the end. 0 does not wait. |
| Cookies from a request file (`--cookie-from-raw`) | /app/wordlists/... | path | A file with one raw request. Put the file in the framework's wordlists folder and write its path as /app/wordlists/name. |
| Cookies (`--cookies`) | name=value | string | Sent with every request. |
| Alert value type (`--custom-alert-type`) | none | none, str | Use str if the value has to be put in quotes. |
| Alert value (`--custom-alert-value`) | 1 | string | 1 |
| Blind XSS payload file (`--custom-blind-xss-payload`) | /app/wordlists/... | path | One payload on each line. Put the file in the framework's wordlists folder and write its path as /app/wordlists/name. |
| Custom payload file (`--custom-payload`) | /app/wordlists/... | path | One payload on each line. Put the file in the framework's wordlists folder and write its path as /app/wordlists/name. |
| Debug logging (`--debug`) | off | On or off | off |
| Remove duplicate targets (`--dedup-urls`) | exact | exact, signature, off | exact |
| Deep scan (`--deep-scan`) | off | On or off | Keeps testing a parameter after the first XSS was found. Finds more ways in, but takes longer. |
| Delay between requests (`--delay`) | 0 milliseconds | int | The pause after each request. Raise it for a fragile target. |
| Report outdated JavaScript libraries (`--detect-outdated-libs`) | off | On or off | Also reports known vulnerable libraries. These are not proven XSS findings. |
| Encoders (`-e`) | url,html | none, url, 2url, 3url, 4url, html, htmlpad, base64, unicode, zwsp | How payloads are encoded. Each extra encoder sends every payload once more. |
| Leave out URLs that match (`--exclude-url`) | regex | string | regex |
| Treat the firewall as (`--force-waf`) | cloudflare, akamai, modsecurity | string | Set it if you already know the web application firewall. |
| Headers (`-H`) | Name: value | string | Sent with every request. |
| Parameter pollution (`--hpp`) | off | On or off | Also sends the parameter twice, which can get past some filters. Sends more requests. |
| Do not test these parameters (`--ignore-param`) | Tool default | string | Passed to tool runner. |
| Ignore these status codes (`--ignore-return`) | 302,403,404 | string | 302,403,404 |
| Only URLs that match (`--include-url`) | regex | string | regex |
| Accept invalid certificates (`--insecure`) | true | true, false | Set it to false to stop at a certificate error. |
| Stop after this many findings (`--limit`) | no limit | int | Later findings are not stored, and the vector is reported as incomplete. |
| Finding types that count toward the limit (`--limit-result-type`) | all | all, v, r, a, i | all |
| Targets at the same time (`--max-concurrent-targets`) | 50 | int | 50 |
| Payloads per parameter, at most (`--max-payloads-per-param`) | 3000 | int | Lower it to send fewer requests. 0 also means 3000. |
| Targets per host (`--max-targets-per-host`) | 100 | int | 100 |
| Parameter wordlist (`-W`) | /app/wordlists/... | path | Put the file in the framework's wordlists folder and write its path as /app/wordlists/name. |
| When the session ends (`--on-session-loss`) | abort | abort, continue | Abort stops and reports the vector as incomplete. Continue scans on without a session, so results can be missing. |
| Use only my payload file (`--only-custom-payload`) | off | On or off | Leaves out the built-in payloads. |
| Store only these finding types (`--only-poc`) | all types | v, r, a, i | V is a proven XSS, R is reflected input, A comes from script analysis and I is a note. |
| Domains out of scope (`--out-of-scope`) | *.dev.example.com | string | *.dev.example.com |
| File with domains out of scope (`--out-of-scope-file`) | /app/wordlists/... | path | Put the file in the framework's wordlists folder and write its path as /app/wordlists/name. |
| Format of the proof of concept (`--poc-type`) | plain | plain, curl, httpie, http-request | plain |
| Proxy (`--proxy`) | http://127.0.0.1:8080 | string | Use an address the Dalfox container can reach. http and socks5 work. |
| Rate limit (`--rate-limit`) | no limit | int | Requests per second in total. |
| Payload lists from the internet (`--remote-payloads`) | none | portswigger, payloadbox | Downloads extra payloads before the scan. Sends many more requests. |
| Parameter word lists from the internet (`--remote-wordlists`) | none | burp, assetnote | Downloads extra word lists before the scan. Sends many more requests. |
| Retries (`--retries`) | 0 | int | A request that is refused with status 429 is always sent again. |
| Wait before a retry (`--retry-delay`) | 1000 milliseconds | int | Doubles with each retry. |
| Test body vectors | off | On or off | Dalfox tests query and path vectors. Turn this on to test request bodies too. This can create data in the application. |
| Test cookie vectors | off | On or off | Dalfox tests query and path vectors. Turn this on to test cookies too. The scan takes longer. |
| Test header vectors | off | On or off | Dalfox tests query and path vectors. Turn this on to test headers too. The scan takes longer. |
| Time limit for the injection step (`--scan-timeout`) | no limit | int | In seconds. A vector that is stopped is reported as incomplete and keeps its findings. |
| Text that proves the session is alive (`--session-check`) | regex | string | Leave it empty to let Dalfox decide. |
| Page for the session check (`--session-check-url`) | the scanned page | string | the scanned page |
| Skip DOM XSS analysis (`--skip-ast-analysis`) | off | On or off | Inline scripts are checked for DOM XSS without sending requests. Turn this on to leave that check out. |
| Skip discovery (`--skip-discovery`) | off | On or off | Tests only the parameters of the vector. Path vectors are then skipped, because they need this step. |
| Skip the search for hidden parameters (`--skip-mining`) | off | On or off | Dalfox guesses further parameter names. Turn this on to send fewer requests. |
| Do not guess names from a word list (`--skip-mining-dict`) | off | On or off | off |
| Do not take names from the page (`--skip-mining-dom`) | off | On or off | Only the search for parameter names in the page is left out. DOM XSS analysis still runs. |
| Skip cookies when looking for reflection (`--skip-reflection-cookie`) | off | On or off | Cookie vectors are skipped when this is on. |
| Skip headers when looking for reflection (`--skip-reflection-header`) | off | On or off | Header vectors are skipped when this is on. |
| Skip the path when looking for reflection (`--skip-reflection-path`) | off | On or off | Path vectors are skipped when this is on. |
| Skip the firewall check (`--skip-waf-probe`) | off | On or off | Leaves out the request that is meant to trigger a web application firewall. |
| Stored XSS mode (`--sxss`) | off | On or off | Sends the payload, then looks for it on another page. Use it for comments, profiles and other stored input. |
| Method for the stored XSS check (`--sxss-method`) | GET | string | GET |
| Stored XSS checks (`--sxss-retries`) | 3 | int | How many times the page is checked after a payload was sent. |
| Page to check for stored XSS (`--sxss-url`) | found from the forms on the page | string | found from the forms on the page |
| Request timeout (`--timeout`) | 10 seconds | int | 10 seconds |
| Firewall bypass (`--waf-bypass`) | auto | auto, force, off | Auto changes the payloads when a web application firewall is found. |
| Slow down for firewalls (`--waf-evasion`) | off | On or off | Sends requests one at a time with pauses once a firewall is found. The scan takes much longer. |
| How sure the firewall check must be (`--waf-min-confidence`) | 0.3 | float | From 0 to 1. |
| Requests at the same time (`--workers`) | 50 | int | Lower it for a fragile target. |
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
