---
title: TruffleHog
type: tool
summary: Leaked credentials, verified as live.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Secrets and data leaks](../workflows/url/sensitive-leak.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-trufflehog-1` |
| Upstream | https://github.com/trufflesecurity/trufflehog |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Secrets and data leaks](../workflows/url/sensitive-leak.md).
2. On the **TruffleHog** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Concurrent workers (`--concurrency`) | Tool default | int | Passed to tool runner. |
| Endpoints to scan (one per line) | https://target/app.js | csv | https://target/app.js |
| Exclude these detectors (`--exclude-detectors`) | Tool default | string | Passed to tool runner. |
| Only the first unverified result per chunk (`--filter-unverified`) | Tool default | On or off | Passed to tool runner. |
| Only these detectors (`--include-detectors`) | Tool default | string | Passed to tool runner. |
| Skip live verification (`--no-verification`) | Tool default | On or off | Passed to tool runner. |
| Result types (`--results`) | verified,unverified,unknown | string | verified,unverified,unknown |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **TruffleHog** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> TruffleHog sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> TruffleHog has no URL source of its own, so the framework fetches what you pointed it at and scans that. Its detectors PARSE what they match before reporting: measured, a random blob between PEM markers is ignored while a real key is caught, which is why it has so few false positives and why silence from it is meaningful. It then tries the credential live, and a verified result is the difference between a string that looks like a key and one that still works.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/sensitive-leak/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/sensitive-leak/tools` | Signed-in user (api:read) |
| `GET` | `/api/sensitive-leak/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/sensitive-leak/{scope_target_id}/candidate-endpoints` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/sensitive-leak/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/sensitive-leak/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/sensitive-leak/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/sensitive-leak/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `manage_sensitive_leak` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
