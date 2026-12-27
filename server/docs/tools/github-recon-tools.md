---
title: GitHub Recon Tools
type: tool
summary: Domains mentioned in the organization's public repositories.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Company: Root domains (API key)](../workflows/company/root-domains-api-key.md) |
| Touches the target | Queries public or third-party sources (does not probe target directly) |
| Needs | github API key |
| Gives you | domains |
| Container | `ars0n-framework-v2-github-recon-1` |
| Upstream | https://github.com/gwen001/github-search |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Company: Root domains (API key)](../workflows/company/root-domains-api-key.md).
2. On the **GitHub Recon Tools** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Collect every domain in matching files (`-a`) | Off. Only domains that contain the company name are kept. | On or off | Finds related brands and domains with a different name. Use it together with a list of domains to leave out. Warning: Also returns many domains that belong to others, such as CDNs and package registries. Check the list before you scan it. |
| Domains to leave out | Nothing is left out. | list | Domains that end with one of these entries are not stored. Add names such as github.com that show up in every search. |
| Also match longer names (`-e`) | Off. The search looks for the exact name. | On or off | Also finds domains with text before or after the company name, such as example-cdn.net for the name example. Warning: A short or common name matches many unrelated domains. Endings with more than five letters are not found this way. |
| Report an empty result as an error | On. | On or off | Turn it off if this company really has no public code, so that the scan counts as successful. Warning: With it off, an empty scan replaces the domains of the scan before it when you consolidate. |
| Endings that count as file names | About 40 common file endings, such as .js, .md and .zip. | list | Entries with these endings are treated as files and not as domains. Remove an ending such as .md or .zip if the company uses it for a domain. Warning: A shorter list lets file names into the results. |
| Store root domains only | Off. Names are stored as they appear in the code. | On or off | Stores example.com instead of www.example.com and api.example.com, which keeps the list of root domains short. |
| Time limit | 120 seconds. | 30 to 1800 seconds | The scan is stopped after this time and keeps the domains found until then. Raise it for a company with a lot of public code. |
| Search script | github-endpoints.py. | github-endpoints.py, github-subdomains.py | github-endpoints.py collects URLs from code. github-subdomains.py collects host names only. |
| Search term | alphanumericStrip, the company name in lower case with only letters and digits. | alphanumericStrip, companyNameVerbatim, rootDomainFromScope | rootDomainFromScope searches for a root domain you already found, which usually gives the best results. companyNameVerbatim uses the name exactly as you entered it. Warning: rootDomainFromScope needs at least one consolidated root domain. Without one the scan uses the company name. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **GitHub Recon Tools** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> GitHub Recon Tools queries external public or keyed sources rather than probing the target directly. Keep API rate limits in mind and only work on targets you are authorized to test.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/github-recon/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/github-recon/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/github-recon` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
