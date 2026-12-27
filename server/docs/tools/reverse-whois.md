---
title: Reverse Whois
type: tool
summary: Domains registered by the same owner, looked up by hand.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Company: Root domains (no API key)](../workflows/company/root-domains-no-key.md) |
| Touches the target | Queries public or third-party sources (does not probe target directly) |
| Needs | No API key required |
| Gives you | domains |
| Upstream | https://www.whoxy.com/reverse-whois/ |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Company: Root domains (no API key)](../workflows/company/root-domains-no-key.md).
2. On the **Reverse Whois** card, press **Configure** if this tool exposes per-target options.
3. Press **Open** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
This tool runs with framework defaults and has no separate per-tool configuration table. Global settings in [Custom HTTP](../reference/custom-http.md) and [API keys](../reference/api-keys.md) apply where relevant.
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Reverse Whois** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> Reverse Whois queries external public or keyed sources rather than probing the target directly. Keep API rate limits in mind and only work on targets you are authorized to test.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/api/reverse-whois-domains` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/api/reverse-whois-domains/{domain_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/api/reverse-whois-domains/{target_id}` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
