---
title: CTL
type: tool
summary: Domains and subdomains from certificate transparency logs (crt.sh).
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Company: Root domains (no API key)](../workflows/company/root-domains-no-key.md); [Wildcard: Subdomain scraping](../workflows/wildcard/subdomain-scraping.md) |
| Touches the target | Queries public or third-party sources (does not probe target directly) |
| Needs | No API key required |
| Gives you | domains, subdomains |
| Upstream | https://crt.sh |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Company: Root domains (no API key)](../workflows/company/root-domains-no-key.md).
2. On the **CTL** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Ask crt.sh to remove duplicates | Off. The framework removes duplicates itself. | On or off | Makes the answer from crt.sh smaller, which can help when a large company runs into the time limit. |
| Leave out names that contain "inc" | Off. | On or off | Removes entries such as "Example Inc" that are company names and not domains. Names with a space or a comma are left out in any case. Warning: Also removes real domains that contain these letters, such as province.example.com. |
| Leave out expired certificates | Off. Expired certificates are included. | On or off | Keeps the results to names that are likely still in use. Warning: Expired certificates often name forgotten hosts, which you then do not see. |
| Report an empty result as an error | Off. | On or off | Shows the scan as failed when it finds no domain, so that you notice it. Warning: A small company can really have no results. The scan then shows as failed although nothing went wrong. |
| Read all names in a certificate | Off. Only the main name of each certificate is read. | On or off | Most certificates list further host names. Turn it on to find many more. Warning: Certificates on shared hosting also list the names of other companies. Check the results before you scan them. |
| How the company name is compared | The standard of crt.sh. | default, =, ILIKE, LIKE, single, any | = finds the exact name only. LIKE and ILIKE accept % as a placeholder, and ILIKE also ignores upper and lower case. single and any are further crt.sh modes. Warning: A loose comparison finds certificates of other companies too. An exact one misses spellings such as "Example, Inc.". |
| Most domains to store | No limit. | 100 to 1e+06 | Set it for a very large company whose results are too long to work with. Warning: Domains beyond this number are not stored. The scan notes how many were left out. |
| Longest top level domain | 24 characters. | 2 to 24 | Names with a longer ending are left out. Lower it to remove entries that are not real domains. Warning: With a low value such as 6, endings like .technology are lost. |
| Warn below this number of domains | No warning. | 0 to 1000 | Adds a note to the scan when it finds fewer domains than this. The scan still counts as successful. |
| Certificate field to search | O, the organization name in the certificate. | O, q, CN, OU, identity | Many companies use free certificates that carry no organization name. If you get no results, try q, which searches all names. Warning: q and identity can also match other companies. |
| Request time limit | 60 seconds. | 5 to 600 seconds | crt.sh is slow for large companies. Raise it if the scan ends with a time limit error. |
| Top level domains to keep | Every top level domain is kept. | list | Keeps only names with these endings, such as com or de. Useful when other companies have a similar name. Warning: Names with any other ending are not stored. |
| Retries | 2. | 0 to 10 | How often a request is repeated when crt.sh is overloaded. Raise it if scans often fail with a server error. |
| Pause between retries | 3 seconds. | 0 to 120 seconds | Gives crt.sh time to recover. A longer pause makes the scan take longer when crt.sh is down. |
| Ask for a compressed answer | Off. | On or off | Sends the same Accept-Encoding header as a browser. Turn it on only if crt.sh refuses the normal request. Warning: The scan can fail to read a compressed answer. |
| User-Agent | A Chrome browser. | string | Change it if crt.sh starts to refuse the scan. |
| Cert Spotter API key | No key. Cert Spotter then only returns a small part of what it knows. | string | Add a key from SSLMate to get full results from Cert Spotter. This matters most when crt.sh is down. Warning: The key is stored with this target's settings and is visible to anyone who can open them. |
| Cert Spotter time limit | 30 seconds. | 5 to 300 seconds | How long to wait for an answer from Cert Spotter. The default is enough in most cases. |
| Ask crt.sh for unique certificates only | Off. The framework removes duplicate names itself. | On or off | Makes the answer smaller, which can help when crt.sh times out on a large domain. The list of names stays the same. |
| Leave out expired certificates | Off. Names from expired certificates are included. | On or off | Asks crt.sh for valid certificates only, so you get fewer old names. Names that only appear on an expired certificate are lost. |
| crt.sh time limit | 45 seconds. | 5 to 300 seconds | How long to wait for an answer from crt.sh. Raise it for a large domain, which can take minutes. Warning: When crt.sh does not answer in time, the scan falls back to Cert Spotter, which returns far fewer names without a key. |
| User agent sent to crt.sh | The user agent of a Chrome browser. | string | Change it only if crt.sh starts to refuse requests. |
| Report a scan without results as failed | Off. A scan that finds nothing is stored as finished. | On or off | Turn it on to notice when a certificate source returned an empty answer. |
| Keep the root domain in the results | On. | On or off | Turn it off to store subdomains only. |
| Most names to store | No limit. | 100 to 1e+06 | Caps the results of a very large domain. Warning: Names over the limit are not stored, and the scan log says so. Leave this empty unless a result is too large to work with. |
| Warn below this many names | No warning. | 0 to 1000 | Adds a warning to the scan log when fewer names come back. A low number often means that crt.sh was down. |
| Retries for each source | 0. Each source is asked once. | 0 to 10 | Repeats a request that failed. crt.sh fails often and usually answers again within seconds, so 2 or 3 is a good choice. Warning: Set a pause between retries too, so you do not flood a busy server. |
| Pause between retries | No pause. | 0 to 60 seconds | How long to wait before asking again. 2 to 5 seconds works well. |
| Sources to use | crt.sh first, and Cert Spotter only when crt.sh fails. | crtsh_then_certspotter, crtsh_only, certspotter_only, union_both | union_both asks both and combines the names, which finds the most. crtsh_only and certspotter_only use a single source. Warning: Without an API key, certspotter_only returns only a few names. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **CTL** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> CTL queries external public or keyed sources rather than probing the target directly. Keep API rate limits in mind and only work on targets you are authorized to test.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/ctl-company/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/ctl-company/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/ctl/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/ctl/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/ctl` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/ctl-company` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
