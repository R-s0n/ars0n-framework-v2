---
title: xssFuzz
type: tool
summary: Context-aware XSS payload fuzzing.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Cross-site scripting](../workflows/url/xss.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-xssfuzz-1` |
| Upstream | https://github.com/Asperis-Security/xssFuzz |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Cross-site scripting](../workflows/url/xss.md).
2. On the **xssFuzz** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Headers (`-H`) | Name:value,Name2:value2 | string | Sent with every request. The values are not tested. |
| Tags and events to try (`--limit`) | all | int | A limit of 4 uses the first 4 tags and events, which is quicker and finds less. |
| Payload file (`-p`) | payloads made for each parameter | path | It replaces the generated payloads. Put the file in the framework's wordlists folder and write its path as /app/wordlists/name. |
| Test only this HTML tag (`--tag`) | all tags | string | all tags |
| Requests at the same time (`-t`) | 5 | int | 5 |
| Check findings in a browser (`-V`) | off | On or off | Proves that the script runs. Without it, a finding means that a dangerous character came back unchanged. |
| Detailed output (`--verbose`) | off | On or off | off |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **xssFuzz** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> xssFuzz sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> xssFuzz issues requests.get only. Its body, file input and crawl options exist in the source but are commented out, so only query vectors are eligible. Where a parameter was discovered without an observed value, the framework supplies one, because xssFuzz matches name=value in the URL text and reports clean when the parameter is absent.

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
