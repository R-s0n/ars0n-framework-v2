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
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Treat zero records as an error | Off, and not implemented. Status 'success' is written once the body decodes, regardless of record count. | On or off | The anti-silent-nothing control. A post-GDPR redacted WHOIS, a company name that does not match the registrant string, and a filter parameter the API ignored all produce the same zero-record 200. None of them is a clean result and all three are stored as one. Warning: None from enabling it. Consider the stronger form as well: fail when record_count is greater than zero but the records array is empty, which is unambiguously a decode mismatch. |
| Follow pagination to the end | Off, and not implemented. Exactly one request is made and no page parameter is sent, so page 1 is all there is. | On or off | THE HEADLINE COVERAGE DEFECT, AND IT LIES ABOUT ITSELF. The response struct decodes meta.total_pages, meta.page and meta.max_page and STORES all three in the result blob. So a company with 37 pages of domains is stored with a healthy-looking total beside a list that is a small fraction of it. The scan is truncated and the stored metadata says so, and nothing reads it. Warning: NOT IMPLEMENTED. When it is, SecurityTrails query allowances are monthly and low on the entry tiers, so an unbounded follow can burn a month's quota on one company. Pair it with maxPages rather than shipping a bare switch. |
| Which SecurityTrails filter the company name is matched against | whois_organization, hardcoded into the URL template. | whois_organization, whois_email, keyword, tld, apex_domain | WHOIS organisation is nearly useless post-GDPR for anything registered through a European registrar or behind privacy protection, because the field is redacted. whois_email against a known registrant address is often far more productive, and keyword catches brand names that never appear in a WHOIS record at all. A company that redacts its WHOIS returns zero from the current query and the scan records that as a success. Warning: A field name the API does not recognise may be IGNORED rather than rejected, which is the same unfiltered-list hazard described under requestMethod. Verify every choice with a real key before relying on one. |
| Ask SecurityTrails to include IP data (include_ips) | Off. Only the organisation filter is sent. | On or off | The company workflow has a Network Ranges step downstream and the IP data would feed it for free. Marginal, but it costs nothing extra on the same query. Warning: It changes the response shape. encoding/json ignores unknown keys, so an extra field is harmless, but a CHANGED shape with records nested differently would decode into zero records and store as a success. |
| Maximum pages to fetch | Effectively 1, because no pagination exists. | 1 to 200 | The cost cap that makes fetchAllPages safe to switch on. Each page is a billable API call. Warning: NOT IMPLEMENTED, and truncation must be recorded on the scan row when the cap bites. A capped result that looks complete is the same defect the current single-page behaviour already has. |
| Warn if fewer than N domains returned | No threshold. | 0 to 1000 | A softer failOnZeroRecords that also catches the pagination truncation: warning when the count equals exactly one page would surface the single-page cap without any new pagination code. Warning: NOT IMPLEMENTED. Set too high it is warning fatigue on small targets. It must warn, never fail. |
| HTTP method used for /v1/domains/list | GET, with the filter supplied as a query-string parameter: ?whois_organization=<company>. | GET, POST | SecurityTrails documents /v1/domains/list as taking its filter in a JSON request BODY, not as a query parameter. If the API accepts the GET form and honours the parameter, the current runner is correct and this option is unnecessary. Warning: THE FIRST THING TO CHECK WITH A REAL KEY, AND IT CANNOT BE GUESSED. Both GET and POST returned 401 unauthenticated, so the probe proves nothing about which one works. If GET-with-query-parameter is not supported, the failure mode is not a 400: it is the API IGNORING an unrecognised parameter and returning an UNFILTERED list of domains, which the runner would store as this company's root domains. Plausible, not empty, not an error, and completely wrong. |
| Per-request timeout | 60, hardcoded as http.Client{Timeout: 60 * time.Second}. | 5 to 600 seconds | The only deadline on this scan. Once pagination exists it becomes a per-page deadline and total scan time becomes maxPages times this. Warning: A timeout surfaces as status 'error' with 'Failed to make request to SecurityTrails API', which is loud and correct. Setting it very low turns working-but-slow queries into errors. |
| Drop records whose WHOIS does not corroborate the company | Off. Every record the API returns is stored verbatim; there is no scope guard of any kind. | On or off | A keyword or organisation filter on a short or generic company name returns other organisations' domains, and this step's output is promoted to Wildcard scope targets. Some corroboration is the only defence available at company level, where there is no root domain to anchor to. Warning: NOT IMPLEMENTED, and it depends on WHOIS data that is redacted more often than not, so an aggressive version would delete most real findings. It should warn on a large drop rather than silently apply. |
| Retries on 429 or 5xx | ZERO. A 429 short-circuits to status 'error' with 'SecurityTrails API rate limit exceeded'. | 0 to 10 | SecurityTrails rate-limits aggressively on the free and entry tiers, so a 429 is an expected outcome rather than an exceptional one when several company scans overlap in an auto-scan session. One 429 currently destroys the whole scan. Warning: NOT IMPLEMENTED. Retrying without honouring Retry-After makes the rate limiting worse and burns the monthly allowance. Ship it with retryBackoffSeconds. |
| Backoff between retries | No retry loop exists. | 0 to 300 seconds | Pairs with retries, and honouring Retry-After is what makes retrying safe rather than rude. Warning: NOT IMPLEMENTED. With maxPages this dominates the worst-case scan duration. |
| Store domains as plain strings rather than objects | OFF. The runner builds an array of OBJECTS carrying hostname, host_provider, mail_provider, alexa_rank and a whois sub-object, and marshals that into the result column. | On or off | MEASURED CROSS-COMPONENT BREAK, AND IT MAKES THIS TOOL CONTRIBUTE NOTHING. The Consolidate Root Domains step in liveWebServers.go reads this scan's result and asserts d.(string) on every entry. A JSON object is not a string, so the assertion fails for EVERY record and the loop body never executes. SecurityTrails domains are decoded, stored, displayed in the results modal, counted on the UI card - and then silently dropped on the floor by consolidation. The scan is a success, the count is non-zero, and zero domains reach the consolidated list. Warning: This is not really a setting; it is a shape mismatch that has to be fixed on one side or the other. Fixing it in the runner loses the whois and provider metadata the results modal shows; fixing it in consolidation keeps both. The WRONG fix is to make it configurable and let an operator pick the shape that silently breaks consolidation, which is why the correct reading of this switch is 'a defect with a name', not 'a preference'. github_recon has the identical break for the identical reason. |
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
