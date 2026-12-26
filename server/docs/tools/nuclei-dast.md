---
title: Nuclei DAST
type: tool
summary: SSRF, open redirect, RFI and XXE with fuzzing templates.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Server-side request forgery](../workflows/url/redirect-ssrf.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-nuclei-1` |
| Upstream | https://github.com/projectdiscovery/fuzzing-templates |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Server-side request forgery](../workflows/url/redirect-ssrf.md).
2. On the **Nuclei DAST** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Concurrent templates (`-c`) | 25 | int | 25 |
| Show fuzz points (`-dfp`) | off. Useful when a vector reports nothing and you want to see what was actually fuzzed | On or off | off. Useful when a vector reports nothing and you want to see what was actually fuzzed |
| Exclude templates (`-et`) | Tool default | string | Passed to tool runner. |
| Additional template path (`-t`) | a directory inside the container | path | a directory inside the container |
| Follow redirects (`-fr`) | off, and it should stay off: the open redirect matchers read the Location header of the 30x itself | On or off | off, and it should stay off: the open redirect matchers read the Location header of the 30x itself |
| Aggression (`-fa`) | low. Measured on a lab with a real SSRF, all three levels found it, so higher is more payloads rather than the difference between finding and not | low, medium, high | low. Measured on a lab with a real SSRF, all three levels found it, so higher is more payloads rather than the difference between finding and not |
| Uninteresting parameter frequency (`-fuzz-param-frequency`) | 10 | int | 10 |
| Override fuzzing mode (`-fm`) | whatever the template says | single, multiple | whatever the template says |
| Override fuzzing type (`-ft`) | whatever the template says | replace, prefix, postfix, infix | whatever the template says |
| Headers (`-H`) | Name: value. Sent with every request, for authentication | string | Name: value. Sent with every request, for authentication |
| Include request and response (`-irr`) | on by default in jsonl output | On or off | on by default in jsonl output |
| Interactsh server (`-iserver`) | ProjectDiscovery's public servers. No account or key is needed | string | ProjectDiscovery's public servers. No account or key is needed |
| Show matcher status (`-ms`) | Tool default | On or off | Passed to tool runner. |
| Disable out-of-band checks (`-ni`) | off. Turning this on leaves only the response-based payloads, which need no external service at all | On or off | off. Turning this on leaves only the response-based payloads, which need no external service at all |
| Proxy (`-proxy`) | Tool default | string | Passed to tool runner. |
| Requests per second (`-rl`) | 150 | int | 150 |
| Retries (`-retries`) | 1 | int | 1 |
| Only these severities (`-severity`) | Tool default | info, low, medium, high, critical | Passed to tool runner. |
| Template sets (`-t`) | ssrf,redirect,rfi,xxe,xinclude. ssrf is response-ssrf and blind-ssrf; redirect is open-redirect and open-redirect-bypass; rfi, xxe and xinclude are all server-side fetches of a URL the request supplied, which is this section's question asked a different way. crlf is off by default: header injection is redirect-adjacent rather than an SSRF | ssrf, redirect, rfi, xxe, xinclude, crlf | ssrf,redirect,rfi,xxe,xinclude. ssrf is response-ssrf and blind-ssrf; redirect is open-redirect and open-redirect-bypass; rfi, xxe and xinclude are all server-side fetches of a URL the request supplied, which is this section's question asked a different way. crlf is off by default: header injection is redirect-adjacent rather than an SSRF |
| Timeout (`-timeout`) | 10 seconds | int | 10 seconds |
| Verbose (`-v`) | Tool default | On or off | Passed to tool runner. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Nuclei DAST** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> Nuclei DAST sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> Runs ProjectDiscovery's own DAST templates with their own payloads and their own severities: response-ssrf and blind-ssrf, open-redirect and open-redirect-bypass, plus generic-rfi, generic-xxe and xinclude-injection, which are all a server fetching a URL the request supplied. It reaches the query string, body, headers and cookies of every eligible vector. A path segment is not fuzzed: nuclei ignores that part even when the template declares it. blind-ssrf uses interactsh rather than your webhook, so re-check what it reports; this nuclei build has been seen failing to decrypt interaction data.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/redirect-ssrf/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/redirect-ssrf/tools` | Signed-in user (api:read) |
| `GET` | `/api/redirect-ssrf/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/redirect-ssrf/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/redirect-ssrf/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/redirect-ssrf/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/redirect-ssrf/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/redirect-ssrf/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `manage_redirect_ssrf` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
