---
title: Shodan CLI / API
type: tool
summary: Domains from Shodan host and certificate data.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Company: Root domains (API key)](../workflows/company/root-domains-api-key.md) |
| Touches the target | Queries public or third-party sources (does not probe target directly) |
| Needs | shodan paid API plan |
| Gives you | domains |
| Upstream | https://shodan.io |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Company: Root domains (API key)](../workflows/company/root-domains-api-key.md).
2. On the **Shodan CLI / API** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Extra searches | None. | list | Adds your own Shodan searches, such as ssl.cert.subject.CN:"example.com" or net:192.0.2.0/24. Warning: Every page of every search uses one query credit of your monthly allowance. |
| Searches to run | All four. | ssl.cert.subject.O, http.title, http.html, org | ssl.cert.subject.O is the most precise, because the name comes from a certificate. org finds the owner of the network, which can be a hosting company. http.title and http.html search page text and match many unrelated sites. Warning: Every page of every search uses one query credit. |
| Domains to leave out | Nothing is left out. | list | Domains that end with one of these entries are not stored. Add hosting names such as amazonaws.com or cloudfront.net. |
| Report an error when every search fails | On. | On or off | Turn it off to store an empty result instead. Warning: With it off, a scan that could not reach Shodan looks like a company without results. |
| Store full host names too | Off. Only the root domain is stored. | On or off | Keeps names such as vpn.example.com next to example.com. Warning: The list of root domains then also contains subdomains. |
| Pages for each search | 5. A page holds up to 100 results. | 1 to 20 | Raise it for a large company, or lower it to save credits. The scan says when there is more to read. Warning: Every page of every search uses one query credit of your monthly allowance. |
| Pause between requests | 1 second. | 0 to 60 seconds | Shodan allows one request per second. Raise it if you scan several companies at the same time. Warning: A shorter pause can end the scan with a rate limit error. |
| Recognize endings such as co.uk | On. | On or off | Turns www.example.co.uk into example.co.uk. Warning: With it off, the result would be co.uk, which is not a domain of the company. |
| Request time limit | 60 seconds. | 5 to 600 seconds | Raise it on a slow connection. |
| Retries | 0. | 0 to 10 | How often a search is repeated after a connection, rate limit or server error. |
| Where to read names from | All four. | ssl.cert.subject.CN, ssl.cert.names, hostnames, http.host | The two certificate fields are the most reliable. hostnames often holds the name of the hosting company, and http.host the name from a web request. |
| Drop the results at a rate limit | Off. What was found until then is stored and marked as partial. | On or off | Turn it on to end the scan as failed when Shodan refuses further requests, even if some searches had results. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Shodan CLI / API** card when the run finishes. Each row shows **How Shodan found it** (Certificate owner, Network owner, Page title, Words on the page, or Provider of the server) and **What it matched** (up to 200 characters from the certificate subject, network owner, page title, page excerpt, or reverse hostname). Runs from before this version show a dash in those columns until you run Shodan again. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> Shodan CLI / API queries external public or keyed sources rather than probing the target directly. Keep API rate limits in mind and only work on targets you are authorized to test.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `GET` | `/api/scopetarget/{id}/scans/shodan-company` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/shodan-company/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/shodan-company/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
