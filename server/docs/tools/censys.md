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
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Extra Censys query terms ANDed onto the search | None. The query is exactly the one field-match, with no date, validity or CA constraint. | string | Censys query syntax supports things this tool badly needs, most obviously a validity window. Without one, a large enterprise's organisation match is dominated by certificates that expired years ago, and every SAN on them becomes a candidate root domain. Warning: Free-text passthrough into a query language. A malformed clause is a 400 (loud); a well-formed but over-narrow clause is a quiet zero stored as 'success'. It must also be percent-encoded by the composer, which the current runner does not do for anything. |
| Treat zero domains as an error | Off, and not implemented. Once the body decodes, status 'success' is written regardless of how many domains came out. | On or off | The specific control that would have caught namesFieldPath being wrong. A response that parses into zero domains while meta.total is non-zero is not a clean result, it is a parser mismatch, and it should be impossible to store it as a success. Warning: None from enabling it. Consider the stronger form: fail when meta.total is greater than zero and the domain count is zero, which is unambiguously a bug and never a legitimate outcome. |
| Also take the certificate's subject Common Name | Off. Only the names array is read; parsed.subject.common_name is never decoded. | On or off | Small but free. On older certificates the CN carries a hostname that is not repeated in the SAN list. Warning: Low. CN fields on OV certificates sometimes carry the ORGANISATION name rather than a hostname, so anything taken from here needs the same is-this-a-hostname test the other tools apply. |
| Pages of results to follow | ONE, and not because of a setting: the runner issues exactly one request, decodes it, and stops. result.links.next is not in the response struct at all, so the pagination cursor Censys returns is discarded unread. | 1 to 100 | THE HEADLINE COVERAGE DEFECT. The runner DOES decode result.total and stores it in the result blob as meta.total, so a company with 48,000 matching certificates is stored with a healthy-looking total beside a list of 100. The scan is capped at 100 certificates and says nothing about it. Warning: NOT IMPLEMENTED. Once it is, it must respect the Censys rate limit and the account's monthly query allowance, because each page is a billable query. A high value on a free-tier key will exhaust the allowance and start returning 429, which this runner treats as a hard error for the whole scan. |
| Where in a hit the certificate names are read from | parsed.names. The response struct nests Names under a parsed object, so a hit's names are only found if the live document nests them the same way. | parsed.names, names, both | SUSPECTED SILENT-ZERO, AND THE FIRST THING TO VERIFY WITH A REAL KEY. The Censys v2 certificates index exposes the DNS names of a certificate as a TOP-LEVEL names array on the hit, not under parsed. If that is the live shape, the decoded names are empty for every hit, the domain set stays empty, and the scan stores an empty domain list with a large meta.total and status 'success'. The tell is exactly that combination. Warning: This cannot be resolved without a Censys key and it must NOT be guessed. Run one authenticated request, print the raw first hit, and pick the path from what came back. If the current path is wrong, every Censys company scan ever run has been a clean-looking zero. |
| Results per page | 100, hardcoded, which is the Censys v2 maximum. | 1 to 100 | Only meaningful once maxPages exists. On its own it can do nothing but reduce coverage, because a single page is all that is ever fetched. Warning: Values above 100 are CLAMPED by Censys rather than rejected, so a larger setting appears to work and does nothing; values below 100 are a straight coverage cut with no error. Setting this without maxPages is reported as an advisory for exactly that reason: its only possible effect is harm. |
| Requests per second against the Censys API | No pacing at all, because only one request is ever made. | 0.1 to 10 | It becomes load bearing the moment maxPages is implemented. Censys's free tier is far below one request per second sustained. Warning: NOT IMPLEMENTED, and INERT until maxPages is set. Shipping a throttle on a single request would be a control that cannot do anything, which is why the UI greys it out rather than accepting a value. |
| Reduce each name to its registrable domain | Off. Every name is stored verbatim, so www.acme.com, api.acme.com and acme.com are three separate entries in a step whose entire purpose is finding ROOT domains. | On or off | This is the Root Domain Discovery phase and its output is consolidated and then promoted to Wildcard scope targets. Full hostnames inflate the consolidated list with hundreds of entries that are all the same root, and an operator trimming that list by hand is doing work the code should do. Warning: MUST BE PUBLIC-SUFFIX AWARE IF IMPLEMENTED. Do not copy shodan_company's reduction: it takes the last two labels and was MEASURED turning www.acme.co.uk into 'co.uk' and host.acme.gov.uk into 'gov.uk'. Reproducing that here would put a public suffix into the company's root-domain list. |
| Per-request timeout | 60, hardcoded as http.Client{Timeout: 60 * time.Second}. | 5 to 600 seconds | The only deadline on this scan. Once pagination exists it becomes a per-page deadline and the total scan time becomes maxPages times this, so the two must be set together. Warning: A timeout is reported as 'Failed to make request to Censys API', which is at least loud. Setting it very low turns slow-but-working queries into errors on exactly the large companies this tool is for. |
| Only keep names under these domain suffixes | Empty, and there is NO scope guard of any kind. Every name in every hit is stored, including names belonging to entirely different organisations. | list | Certificates on shared hosting, CDNs and multi-tenant SaaS routinely carry SANs for dozens of unrelated customers. The Wildcard workflow's ctl step has an explicit suffix predicate for exactly this reason; the company Censys runner has nothing equivalent, because at company level there is no single root domain to anchor to. An operator-supplied suffix list is the only available anchor. Warning: An over-narrow list silently deletes real findings and, because this runner writes 'success' for an empty domain set, a typo produces a clean-looking zero. It should warn on a large drop rather than fail. |
| Retries on 429 or 5xx | ZERO. There is no retry loop; a 429 short-circuits to status 'error'. | 0 to 10 | Censys enforces a low request rate on free and community accounts, and a 429 is normal rather than exceptional when several company scans overlap. Today a single 429 destroys the whole scan. Warning: NOT IMPLEMENTED, and a retry that ignores the Retry-After header makes the rate limiting worse. Ship it with retryBackoffSeconds and Retry-After honouring, or not at all. |
| Backoff between retries | No retry loop exists, so no backoff exists. | 0 to 300 seconds | Pairs with retries. Censys's documented guidance is to back off on 429 rather than hammer. Warning: NOT IMPLEMENTED. With maxPages this becomes the dominant term in worst-case scan duration. |
| Certificate field matched against the company name | parsed.subject.organization, hardcoded into the query template. | parsed.subject.organization, parsed.subject.organizational_unit, parsed.subject_dn, parsed.issuer.organization, names | The subject organization field only exists on OV and EV certificates, where a CA validated and stamped the legal entity name. A company that issues everything through Let's Encrypt or ACM has an EMPTY organisation field on every certificate and this query returns zero hits, which today is stored as a normal successful scan. Falling back to parsed.subject_dn, a substring match over the whole distinguished name, or to the issuer organisation for a company that runs its own CA, is the difference between a result and a blank. Warning: A field name Censys does not recognise is NOT necessarily an error: Censys Search syntax treats an unknown left-hand side as a literal term, so a typo can silently become a full-text search over every certificate and return a large, plausible, completely wrong result set. Verify each choice with a real key before relying on one. |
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
