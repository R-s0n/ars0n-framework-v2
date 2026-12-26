---
title: REcollapse
type: tool
summary: SSRF from webhook URL payloads on every parameter.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Server-side request forgery](../workflows/url/redirect-ssrf.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-recollapse-1` |
| Upstream | https://github.com/0xacb/recollapse |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Server-side request forgery](../workflows/url/redirect-ssrf.md).
2. On the **REcollapse** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Include alphanumeric bytes (`-an`) | Tool default | On or off | Passed to tool runner. |
| Output encoding (`-e`) | 1 URL-encoded. 2 unicode, 3 raw, 4 double URL-encoded | 1, 2, 3, 4 | 1 URL-encoded. 2 unicode, 3 raw, 4 double URL-encoded |
| Listening Webhook URL | https://webhook.site/8f3c... | string | The URL the payloads point at. A server-side request forgery is proved by the target making a request to somewhere you control, so this has to be reachable from the internet rather than from your own machine. A localhost address is refused on save. |
| Max normalizations (`-mn`) | 3 | int | 3 |
| Max truncations (`-mt`) | 3 | int | 3 |
| Variation modes (`-m`) | 1,2,3,4,5,6,7. 1 starting, 2 separator, 3 normalization, 4 termination, 5 regex metacharacters, 6 case folding, 7 byte truncation | 1, 2, 3, 4, 5, 6, 7 | 1,2,3,4,5,6,7. 1 starting, 2 separator, 3 normalization, 4 termination, 5 regex metacharacters, 6 case folding, 7 byte truncation |
| Delay between payloads | 100 milliseconds | int | Every payload is one small request, so an unpaced loop is the fastest way to look like a denial of service to a target that agreed to be scanned. Set 0 only against your own lab. |
| Byte range (`-r`) | 0,0xff | string | 0,0xff |
| Maximum mutations to send | 250 | int | Caps the REcollapse MUTATIONS sent at one parameter. The framework's own structural bypass forms are always sent on top and are not counted against this, because there are only a couple of dozen and they are the ones that get past an allowlist. Read the cost as payloads x probeable parameters x vectors: raising this to 5000 on a corpus of 60 vectors is a quarter of a million requests. |
| Results auth header | Api-Key: abc123 | string | Sent when reading the results URL, for a private inbox. Optional, but webhook.site answers an unauthenticated read with a 302 to its login page, and a login page contains no tokens, which reads exactly like no callback arrived. |
| Webhook Results URL | https://webhook.site/token/8f3c.../requests | string | The URL the framework READS afterwards to find out which payloads called back. Anything that returns the received requests as text or JSON works, because the check is whether a run's canary token appears in what it returns. |
| Fuzzing bytes (`-s`) | 1 | int | 1 |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **REcollapse** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> REcollapse sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> The framework's own SSRF scan. REcollapse mutates your webhook URL into a payload list (it has no network code of its own), and the framework sends every payload at every probeable parameter of this vector, each carrying a canary unique to that parameter. A redirect to your webhook host or a response carrying /etc/passwd, a cloud metadata document or an internal service banner is recorded immediately; everything else is decided at the end of the scan by reading the results URL for the canaries that arrived. A parameter that is a session cookie, a CSRF token or a load balancer value is NOT probed, because overwriting one ends the scan instead of testing it.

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
