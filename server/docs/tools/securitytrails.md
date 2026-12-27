---
title: SecurityTrails
type: tool
summary: Historical domains and DNS for the company's names.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Company: Root domains (API key)](../workflows/company/root-domains-api-key.md) |
| Touches the target | Queries public or third-party sources (does not probe target directly) |
| Needs | securitytrails API key |
| Gives you | domains |
| Upstream | https://securitytrails.com |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Company: Root domains (API key)](../workflows/company/root-domains-api-key.md).
2. On the **SecurityTrails** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Report an empty result as an error | On. | On or off | Turn it off if SecurityTrails really has no domains for this company, so that the scan counts as successful. Warning: With it off, an empty scan replaces the domains of the scan before it when you consolidate. |
| Field to search | whois_organization, the organization in the domain's WHOIS record. | whois_organization, whois_email, keyword, tld, apex_domain | WHOIS records often hide the organization. Try keyword to find the company name in the domain itself. Warning: keyword can also match other companies. |
| Pages to read | 5. A page holds up to 100 domains. | 1 to 200 | Raise it for a large company, or lower it to save queries. The scan says when there is more to read. Warning: Every page uses one query of your monthly allowance. |
| Warn below this number of domains | No warning. | 0 to 1000 | Adds a note to the scan when it finds fewer domains than this. The scan still counts as successful. |
| Request time limit | 60 seconds for each page. | 5 to 600 seconds | Raise it if the scan ends with a time limit error. |
| Keep only domains whose WHOIS names the company | Off. Every domain that SecurityTrails returns is kept. | On or off | Removes domains of other companies with a similar name. Warning: Domains with a hidden WHOIS record are removed too. If no domain has WHOIS data, all of them are kept. |
| Retries | 0. | 0 to 10 | How often a request is repeated after a rate limit or server error. Warning: Repeated requests can count against your monthly allowance. |
| Pause between retries | No pause. | 0 to 300 seconds | Raise it when retries fail with a rate limit error. |
| Store domain names only | Off. The provider and WHOIS details are stored too. | On or off | Keeps the stored result small. The results window then shows no provider or WHOIS details. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **SecurityTrails** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> SecurityTrails queries external public or keyed sources rather than probing the target directly. Keep API rate limits in mind and only work on targets you are authorized to test.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `GET` | `/api/scopetarget/{id}/scans/securitytrails-company` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/securitytrails-company/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/securitytrails-company/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
