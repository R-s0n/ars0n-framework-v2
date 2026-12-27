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
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Also insert letters and digits (`-an`) | off | On or off | off |
| Encoding of the payloads (`-e`) | 1 | 1, 2, 3, 4 | 1 URL encoding, 2 Unicode, 3 none, 4 double URL encoding. |
| Webhook URL | https://webhook.site/your-id | string | The payloads point here. A request that arrives proves the finding, so the address must be reachable from the internet. Localhost is refused. |
| Similar characters for each letter (`-mn`) | 3 | int | 3 |
| Cut-off forms for each character (`-mt`) | 3 | int | 3 |
| Places to change (`-m`) | 1,2,3,4,5,6,7 | 1, 2, 3, 4, 5, 6, 7 | 1 start, 2 separators, 3 similar characters, 4 end, 5 regex characters, 6 upper and lower case, 7 cut-off characters. |
| Pause between requests | 100 milliseconds | int | Use 0 only for your own test systems. |
| Characters to insert (`-r`) | 0,0xff | string | First and last byte value. |
| Most payloads for each parameter | 250 | int | The known ways around a filter are always sent too, about two dozen. A higher number multiplies with every parameter and vector, so a scan can grow very large. |
| Header for reading the results | Api-Key: your-key | string | Needed if the inbox is private. Without it, webhook.site shows a login page and no finding is confirmed. |
| URL with the received requests | https://webhook.site/token/your-id/requests | string | The framework reads this page after the scan to see which payloads arrived. It can return text or JSON. |
| Characters to insert at once (`-s`) | 1 | int | 2 or more creates very many payloads. |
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

**AI assistant:** Call `manage_redirect` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
