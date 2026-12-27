---
title: Censys
type: tool
summary: Domains and hosts from Censys search.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Company: Root domains (API key)](../workflows/company/root-domains-api-key.md) |
| Touches the target | Queries public or third-party sources (does not probe target directly) |
| Needs | censys paid API plan |
| Gives you | domains |
| Upstream | https://censys.io |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Company: Root domains (API key)](../workflows/company/root-domains-api-key.md).
2. On the **Censys** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Extra search terms | None. | string | Added to the search with "and", in the Censys Query Language. For example cert.parsed.issuer.organization: "Example CA" keeps the certificates of one issuer. Warning: Terms for the old Censys search no longer work. Certificate fields now start with cert. |
| Report an empty result as an error | On. | On or off | Turn it off if Censys really has no certificates for this company, so that the scan counts as successful. Warning: With it off, an empty scan replaces the domains of the scan before it when you consolidate. |
| Read the main name of the certificate too | Off. Only the list of names is read. | On or off | Finds extra names in older certificates. |
| Pages to read | 5. A page holds up to 100 certificates. | 1 to 100 | Raise it for a large company, or lower it to save credits. The scan says when there is more to read. Warning: Every page uses one credit of your allowance. The Starter plan stops after 5 pages. |
| Results for each page | 100, the most that Censys allows. | 1 to 100 | Lower it only for a quick test. Warning: Fewer results for each page means that the scan finds less, unless you also read more pages. |
| Requests per second | No limit. | 0.1 to 10 | Lower it if Censys refuses requests. |
| Store root domains only | Off. Names are stored as they appear in the certificate. | On or off | Stores example.com instead of www.example.com and api.example.com, which keeps the list of root domains short. |
| Request time limit | 60 seconds for each page. | 5 to 600 seconds | Raise it if the scan ends with a time limit error. |
| Keep only these domains | Everything is kept. | list | Stores only names that end with one of these entries. Useful because certificates on shared hosting also list the names of other companies. Warning: Names with any other ending are not stored. |
| Retries | 0. | 0 to 10 | How often a request is repeated after a rate limit or server error. Warning: Repeated requests can count against your monthly allowance. |
| Pause between retries | No pause. | 0 to 300 seconds | Raise it when retries fail with a rate limit error. |
| Certificate field to search | parsed.subject.organization, the organization name in the certificate. | parsed.subject.organization, parsed.subject.organizational_unit, parsed.subject_dn, parsed.issuer.organization, names | Many companies use free certificates that carry no organization name. If you get no results, try names, which finds host names that contain the company name without spaces. Warning: The wider fields can also match other companies. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Censys** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> Censys queries external public or keyed sources rather than probing the target directly. Keep API rate limits in mind and only work on targets you are authorized to test.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/censys-company/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/censys-company/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/censys-company` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
