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
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Additional Shodan query strings | None. Only the four templates above are ever sent. | list | Shodan's filter language has several filters better suited to this step than any of the four, notably ssl.cert.subject.CN, ssl:"<name>", asn: and net: once the network-ranges step has found the company's ASN. Being able to add one is the difference between a generic sweep and a targeted one. Warning: Free text into a query language, and it inherits the encoding defect: any query containing a space is a 400 that the runner swallows. It also multiplies query-credit spend, which on Shodan is a hard monthly allowance, and once exhausted the API returns 429 which this runner treats as a reason to stop early and still record success. |
| Which Shodan queries to run | All four, hardcoded and always in this order: ssl.cert.subject.O, http.title, http.html, org. Every scan spends four query credits. | ssl.cert.subject.O, http.title, http.html, org | The four are wildly different in precision and cost. ssl.cert.subject.O is the precise one: a CA validated that organisation name onto the certificate. http.html is a FULL-TEXT MATCH ON PAGE BODIES, so it matches any host on the internet that merely mentions the company - partners, resellers, news articles, job boards - and every hostname on those hosts is then turned into a company root domain. org matches the network owner registered against the IP, which for a company hosted on AWS is Amazon, not the company. Precision-first hunting wants ssl.cert.subject.O alone; a broad sweep wants all four and expects to trim by hand. Warning: AN EMPTY LIST IS REFUSED ON SAVE. With no queries the loop body never executes, the domain list stays nil, and the scan stores zero domains with status 'success', which is indistinguishable from a company with no Shodan footprint. Dropping http.html is also a real coverage cut with no signal: the scan just finds less and still reports success. |
| Domain suffixes never stored as a company root domain | Empty. There is no exclusion list, so shared-infrastructure names are stored as company assets. | list | Measured consequence of the naive root-domain reduction: acme.s3.amazonaws.com yields 'amazonaws.com'. Certificate SANs on CDN and PaaS edges do the same for cloudfront.net, azurewebsites.net, herokuapp.com and akamaized.net. Every one of those is a third party that is out of scope on every programme. Warning: An over-broad list silently deletes real findings - some companies genuinely do own names under a provider suffix - and because this runner records success on an empty set, a bad list produces a clean zero. |
| Error the scan when every query failed | Off, and not implemented. searchShodanForCompany returns an error type and NEVER returns a non-nil error: every failure path inside the loop is a log line followed by continue or break, so the caller always takes the success branch. | On or off | MEASURED, AND THIS IS THE HEADLINE FINDING FOR THIS TOOL. Because the company name is interpolated into the query string unencoded, a company name containing a SPACE produces a request line with a raw space in it. Measured against the REAL api.shodan.io: `org:"Hackerone"` returned 401 (reached auth), `org:"Acme Widgets"` returned HTTP 400 WITH AN EMPTY BODY, and the percent-encoded form returned 401 again. So for any multi-word company - which is most companies - all four queries return 400, all four are swallowed, and the scan is stored as 'success' with zero domains. A tool that sent four malformed requests and read nothing is recorded identically to a company with no Shodan presence. Warning: Enabling it is strictly safer than the default. The encoding bug itself is NOT a setting and is refused as framework-owned; this option is the safety net that would have made it visible years ago. It must count OUTCOMES, not just the final list: a scan where 3 of 4 queries 400'd and one succeeded should warn, not pass silently. |
| Keep the full hostname as well as the root domain | Off. Every hostname, certificate CN, SAN and HTTP Host header value is reduced to two labels before it is stored, so the subdomain information Shodan supplied is destroyed before it reaches the database. | On or off | Shodan is one of the few sources in this workflow that returns real, currently-live hostnames with ports and banners attached. Throwing the left-hand labels away and keeping only the registrable domain discards the most useful part, and the Wildcard workflow then spends an amass run rediscovering names Shodan already had. Warning: Storing full hostnames in a ROOT DOMAIN step changes what the consolidation list MEANS, so it cannot be turned on without deciding where the hostnames go. It is a pipeline change, not a toggle. |
| Pages of matches to fetch per query | ONE. No page parameter is sent, so Shodan returns page 1 only. Shodan's page size is 100 matches, so the hard ceiling is 100 per query and 400 per scan. | 1 to 20 | The response's Total field is decoded into the struct and then thrown away - not stored, not logged - so nothing anywhere records that a query matched 12,000 hosts and 100 were read. For a large company this is the difference between a handful of root domains and a real inventory. Warning: Each page is a separate billable query credit and credits are a monthly allowance, not a rate. Exhausting the allowance returns 429, which today breaks the loop and stores whatever had accumulated as a 'success'. The save endpoint reports the credit cost of the value chosen. |
| Pause between Shodan queries | 1 second, hardcoded as time.Sleep(1 * time.Second) at the END of every loop iteration INCLUDING the last one, so every scan pays a second it does not need. | 0 to 60 seconds | Shodan's documented API limit is one request per second. The current value is exactly at the limit with no margin, which is fine for one scan and not fine when an auto-scan session runs several company targets concurrently, since each has its own goroutine and none of them know about the others. Warning: Lowering it to 0 invites 429. A 429 does not error the scan: it breaks out of the query loop, abandoning the remaining queries, and the scan is still stored as 'success' with a partial domain set and no record that anything was skipped. |
| Use the public suffix list when reducing hostnames to root domains | OFF, and there is no public suffix list anywhere in this path. extractRootDomain splits on dots and returns the last two labels, always. | On or off | MEASURED by running the verbatim function: www.acme.co.uk becomes 'co.uk', api.acme.com.au becomes 'com.au', mail.acme.co.jp becomes 'co.jp', host.acme.gov.uk becomes 'gov.uk', acme.co.za becomes 'co.za' and acme.s3.amazonaws.com becomes 'amazonaws.com'. Every company outside the flat-gTLD world has its results replaced by the public suffix it lives under. Warning: SCOPE ESCAPE, AND IT IS NOT THEORETICAL. Consolidation reads Shodan's domains verbatim with no validation and merges them into the consolidated root-domain list, which the UI then offers to promote into Wildcard scope targets. Promoting 'co.uk' as a wildcard root means an operator can start a subdomain enumeration against the whole of the United Kingdom's commercial namespace. Treat this as a defect to fix rather than an option to leave off, and until it is fixed the consolidation step needs a public-suffix rejection guard of its own. |
| Per-request timeout | NONE. This is the only tool in the phase that uses bare http.Get, which is http.DefaultClient, which has NO Timeout set. Censys, SecurityTrails and ctl_company all construct a client with a 60-second timeout; this one does not. | 5 to 600 seconds | There is no deadline anywhere in this scan: no client timeout, no context, no exec deadline. A connection that hangs leaves the goroutine blocked forever, the shodan_company_scans row stuck at 'running', and nothing in the framework will ever clean it up. Warning: The ABSENCE is the danger. Any value at all is an improvement, and matching the other three tools at 60 seconds is the obvious default. Note that a timeout would surface as the same `continue` path as a 400, so it must be counted as a failed query rather than swallowed. |
| Retries per query on a transport error or 5xx | ZERO. On a transport error the code logs a WARN and moves to the next query; on any non-200 other than 429 it logs a WARN and moves on; on 429 it abandons the remaining queries entirely. | 0 to 10 | Because every failure mode here is a silent `continue`, the difference between one flaky request and a scan that reports a smaller number is invisible. Retrying is cheap and makes the loud path - all queries failed - actually reachable. Warning: NOT IMPLEMENTED. Retrying a 429 without honouring Retry-After makes Shodan's rate limiting worse and burns credits. |
| Which fields of a match are harvested | All four, hardcoded: the certificate subject CN, the certificate SAN list, the host's hostnames array, and http.host. | ssl.cert.subject.CN, ssl.cert.names, hostnames, http.host | hostnames on a Shodan match is reverse-DNS derived and is frequently the hosting provider's PTR record rather than anything the company owns, and http.host is whatever Host header Shodan happened to send. The two certificate fields are the trustworthy ones, and being able to harvest only those is the precision setting that pairs with enabledQueries. Warning: An empty selection makes every match yield nothing while the scan still reports success, so it is refused on save the same way an empty enabledQueries is. |
| Error the scan when Shodan returns 429 | Off. On 429 the runner logs a warning and breaks, so the remaining queries are abandoned and whatever was collected so far is stored as a complete, successful result. | On or off | A rate-limited scan is a partial scan. Today the partial result is stored with no marker, so a second scan run when the limit clears will find more domains and look like the company grew. Warning: Turning it on converts a partial result into no result at all unless the runner also stores what it had. The better shape is to store the partial AND mark it, but a vocabulary can only offer the switch; the runner has to carry the marker. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Shodan CLI / API** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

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
