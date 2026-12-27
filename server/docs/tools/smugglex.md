---
title: smugglex
type: tool
summary: HTTP request smuggling: CL.TE, TE.CL and CL.0.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Request smuggling](../workflows/url/smuggling.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-smugglex-1` |
| Upstream | https://github.com/hahwul/smugglex |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Request smuggling](../workflows/url/smuggling.md).
2. On the **smugglex** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Normal requests for comparison (`--baseline-count`) | 3 | int | More makes the time comparison more reliable. |
| Own CA certificate (`--cacert`) | /app/wordlists/... | path | A PEM file. Put the file in the framework's wordlists folder and write its path as /app/wordlists/name. |
| Unusual Content-Length | Tool default | On or off | Repeated, padded and invalid Content-Length headers. |
| CL.TE | Tool default | On or off | The front end reads Content-Length and the back end Transfer-Encoding. |
| URLs at the same time (`-j`) | 1 | int | 1 |
| Use cookies from the target (`--cookies`) | off | On or off | Asks for the page once and sends the cookies it sets with each test. |
| Pause between requests (`-d`) | 0 milliseconds | int | 0 milliseconds |
| Stop at the first finding (`-1`) | off | On or off | off |
| Read the answer to a hidden request | Tool default | On or off | On a live site this can be the answer to another visitor, and it is stored in the results. Turn it on only if you have permission. |
| Reach internal ports | Tool default | On or off | Sends hidden requests to ports on the server itself. |
| Look for hidden paths | Tool default | On or off | Sends hidden requests to paths behind the front end. |
| Internal ports (`--exploit-ports`) | 22,80,443,8080,3306 | string | 22,80,443,8080,3306 |
| Show a hidden request | Tool default | On or off | Makes the target show the hidden request in a page that repeats its input. |
| Send your own hidden request | Tool default | On or off | Set "Hidden request" too. |
| List of paths (`--exploit-wordlist`) | /app/wordlists/... | path | Put the file in the framework's wordlists folder and write its path as /app/wordlists/name. |
| Identify the proxy first (`--fingerprint`) | off | On or off | off |
| Also try changed payloads (`--fuzz`) | off | On or off | Sends more requests. |
| Start number for changed payloads (`--fuzz-seed`) | 42 | int | The same number gives the same payloads. |
| HTTP/2 | Tool default | On or off | Passed to tool runner. |
| HTTP/2 to HTTP/1.1 | Tool default | On or off | Only for HTTPS sites. |
| Upgrade to HTTP/2 without TLS (h2c) | Tool default | On or off | Passed to tool runner. |
| Headers (`-H`) | Name: value | string | Sent with every request. |
| Accept invalid certificates (`-k`) | off | On or off | off |
| Most payloads for each check (`--max-payloads`) | no limit | int | no limit |
| Method (`-m`) | POST | string | POST |
| HTTP proxy URL (`-x`) | http://127.0.0.1:8080 | string | Use an address the smugglex container can reach. |
| Page that repeats its input (`--reveal-endpoint`) | the scanned path | string | the scanned path |
| Parameter that is repeated (`--reveal-param`) | q | string | q |
| Hidden request (`--smuggle-request`) | GET /admin HTTP/1.1 | string | GET /admin HTTP/1.1 |
| TE.CL | Tool default | On or off | The front end reads Transfer-Encoding and the back end Content-Length. |
| TE.TE | Tool default | On or off | Unusual Transfer-Encoding headers that only one of the two accepts. |
| Request timeout (`-t`) | 10 seconds | int | Many checks wait for a timeout, so a higher value makes the scan much slower. |
| Detailed output (`-V`) | Tool default | On or off | Passed to tool runner. |
| Host header (`--vhost`) | from the URL | string | from the URL |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **smugglex** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> smugglex sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> smugglex tests the URL, not a parameter, so every attack vector on a URL is one scan. Findings are graded by what the tool itself reported: a high confidence result backed by a status or body difference is worth acting on, while a low confidence one whose only evidence is a connection timeout usually means the endpoint hangs on malformed framing rather than that it desyncs. Measured against a lab with exactly one desync, five separate checks reported low confidence findings, so treat the check name as the probe that fired rather than as the class of the bug. It does not follow redirects, and there is no flag to make it.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/smuggling/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/smuggling/tools` | Signed-in user (api:read) |
| `GET` | `/api/smuggling/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/smuggling/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/smuggling/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/smuggling/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/smuggling/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/smuggling/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `manage_smuggling` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
