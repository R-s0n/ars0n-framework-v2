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
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Baseline requests for timing (`--baseline-count`) | 3 | int | 3 |
| Custom CA certificate (PEM) (`--cacert`) | Tool default | path | Passed to tool runner. |
| CL edge cases (duplicated, padded and malformed Content-Length) | Tool default | On or off | Passed to tool runner. |
| CL.TE (front-end Content-Length, back-end Transfer-Encoding) | Tool default | On or off | Passed to tool runner. |
| Concurrent URLs (`-j`) | 1 | int | 1 |
| Fetch and reuse cookies from a first request (`--cookies`) | Tool default | On or off | Passed to tool runner. |
| Delay between requests (ms) (`-d`) | 0 | int | 0 |
| Stop at the first finding (`-1`) | Tool default | On or off | Passed to tool runner. |
| Capture (recovers a smuggled response, which on a live site can be another user's) | Tool default | On or off | Passed to tool runner. |
| Localhost access (sends smuggled requests at internal ports) | Tool default | On or off | Passed to tool runner. |
| Path fuzzing (sends smuggled requests at back-end paths) | Tool default | On or off | Passed to tool runner. |
| Ports for the localhost exploit (`--exploit-ports`) | 22,80,443,8080,3306 | string | 22,80,443,8080,3306 |
| Reveal (reflects a smuggled request back through a form field) | Tool default | On or off | Passed to tool runner. |
| Smuggle (makes the back-end process an attacker-chosen request) | Tool default | On or off | Passed to tool runner. |
| Wordlist for path fuzzing (`--exploit-wordlist`) | Tool default | path | Passed to tool runner. |
| Fingerprint the proxy first (`--fingerprint`) | Tool default | On or off | Passed to tool runner. |
| Mutation fuzzing (`--fuzz`) | Tool default | On or off | Passed to tool runner. |
| Fuzz seed (`--fuzz-seed`) | 42 | int | 42 |
| H2 (HTTP/2 request handling) | Tool default | On or off | Passed to tool runner. |
| H2 downgrade (H2.CL and H2.TE, HTTPS targets only) | Tool default | On or off | Passed to tool runner. |
| H2C (cleartext HTTP/2 upgrade) | Tool default | On or off | Passed to tool runner. |
| Extra header (`-H`) | Authorization: Bearer ... | string | Authorization: Bearer ... |
| Skip TLS certificate verification (`-k`) | Tool default | On or off | Passed to tool runner. |
| Max payloads per check (`--max-payloads`) | Tool default | int | Passed to tool runner. |
| Method (`-m`) | POST | string | POST |
| HTTP proxy URL (`-x`) | http://127.0.0.1:8080 | string | http://127.0.0.1:8080 |
| Reflecting endpoint for reveal (`--reveal-endpoint`) | the scanned path | string | the scanned path |
| Form parameter reveal reflects (`--reveal-param`) | q | string | q |
| Inner request for smuggle and capture (`--smuggle-request`) | GET /admin HTTP/1.1 | string | GET /admin HTTP/1.1 |
| TE.CL (front-end Transfer-Encoding, back-end Content-Length) | Tool default | On or off | Passed to tool runner. |
| TE.TE (obfuscated Transfer-Encoding one end ignores) | Tool default | On or off | Passed to tool runner. |
| Socket timeout (seconds) (`-t`) | 10 | int | 10 |
| Verbose (log every request) (`-V`) | Tool default | On or off | Passed to tool runner. |
| Host header override (`--vhost`) | Tool default | string | Passed to tool runner. |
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
