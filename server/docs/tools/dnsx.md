---
title: DNSx
type: tool
summary: DNS records for every root domain, to spot cloud hosting.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Company: Cloud assets (DNS)](../workflows/company/cloud-assets-dns.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | DNS records |
| Container | `ars0n-framework-v2-dnsx-1` |
| Upstream | https://github.com/projectdiscovery/dnsx |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Company: Cloud assets (DNS)](../workflows/company/cloud-assets-dns.md).
2. On the **DNSx** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Omit the raw record dump from the JSON (`-or`) | OFF. The runner does not pass it, so every stored result carries the full `all` array. | On or off | MEASURED CORRECTION TO --help: -or does NOT remove raw_resp as the help text claims; it removes the `all` key, which is the array of raw text record lines and is the largest field in the output. Nothing in ParseDNSxResultsDomainCentric reads `all` or `raw_resp`, so switching this on is a pure storage saving in dnsx_company_domain_results and dnsx_raw_results across every selected domain. Warning: The `all` array is the only place the literal wire-format records are kept, so anything that displays or re-parses the raw stored result loses that detail. Confirm nothing in DNSxCompanyResultsModal renders it before defaulting this on. |
| A records (IPv4) (`-a`) | ON. The runner hardcodes -a, and -a is also dnsx's documented default when no type flag is given at all. | On or off | A records are the reason this step exists. They populate dnsx_company_dns_records with record_type 'A', which the whole company IP inventory is built from. Warning: TURNING THIS OFF IS THE SINGLE MOST DAMAGING SETTING ON THE TOOL. ConsolidateAttackSurface joins dnsx_company_dns_records on record_type = 'A' to build the company IP inventory and to attribute cloud assets, so an A-less scan silently empties parts of the consolidated attack surface, not just this tool's own table. Measured: passing only -txt returns only txt and no a. |
| AAAA records (IPv6) (`-aaaa`) | ON. Hardcoded by the runner. | On or off | IPv6-only company assets exist and are routinely missed by IPv4-only pipelines. Cheap to keep on. Warning: Turning it off is a quiet coverage cut; nothing downstream reports that IPv6 was not asked for. |
| CNAME records (`-cname`) | ON. Hardcoded by the runner. | On or off | CNAMEs are how cloud assets and third-party SaaS are identified for a company target - a CNAME to s3.amazonaws.com, azureedge.net or a dangling vendor host - and they are the input to subdomain-takeover reasoning downstream. Warning: Turning it off removes the primary evidence for cloud attribution and takeover candidates while the scan still reports a healthy count of A records. |
| MX records (`-mx`) | ON. Hardcoded by the runner. | On or off | Reveals the mail provider and often an on-premise mail gateway that is not otherwise in scope discovery. Warning: Not a blinding risk, but a data-quality bug is visible in the measurement: a null MX comes back as a single empty string and the parser inserts an EMPTY STRING as an MX record row. That is a parser defect rather than a config one, and a screen that advertises MX should not pretend the rows are clean. |
| NS records (`-ns`) | ON. Hardcoded by the runner. | On or off | Nameserver delegation identifies the DNS provider and exposes delegation to a provider the company no longer controls, which is the classic company-scale takeover. Warning: Turning it off removes the only signal for delegation takeover, and nothing else in the workflow collects it. |
| PTR records (`-ptr`) | ON. Hardcoded by the runner. | On or off | Reverse lookups on a hostname almost never return anything - no ptr key appeared for the measured domain - so this is the cheapest record type to turn off on a large sweep. It is useful only when the input is an IP rather than a name. Warning: Almost none. This is the one record type where switching off is a cost saving rather than a coverage cut. |
| SRV records (`-srv`) | ON. Hardcoded by the runner. | On or off | SRV on a bare apex almost never resolves - no srv key appeared for the measured domain - so like PTR this is a query per domain that usually buys nothing and is reasonable to switch off on a wide company sweep. Warning: Almost none, for the same reason as PTR. |
| TXT records (`-txt`) | ON. Hardcoded by the runner. | On or off | SPF includes and domain-verification tokens enumerate a company's SaaS estate for free. The measured example response carried an SPF record and a verification token in one query. Warning: Turning it off costs the cheapest SaaS-inventory signal available, silently. |
| DNS resolvers (`-r`) | Unset. dnsx uses its built-in pool (1.0.0.1, 8.8.8.8, 8.8.4.4, 9.9.9.9, 149.112.112.112, 208.67.222.222, 208.67.220.220, 1.1.1.1). The runner sets none, so this step and the amass step in the same workflow currently resolve through DIFFERENT resolver sets. | list | The only lever on resolution quality here. Public resolvers that NXDOMAIN-hijack or geo-split produce wrong A records, which flow straight into the company IP inventory. Measured: a single IP and a comma-separated list are both accepted and the resolver actually used is echoed back in the JSON resolver field, so the setting is verifiable from stored output. Warning: TWO SILENT BLINDS, BOTH MEASURED. An unreachable resolver (-r 192.0.2.1) exits 0 with ZERO bytes of stdout and no error, and the runner stores that as a successfully scanned domain with no DNS records. A FILE PATH is worse: dnsx documents -r as 'file or comma separated', so /app/resolvers.txt is accepted, the file does not exist inside this container, and it exits 0 with ZERO stdout and no error. The save endpoint refuses anything that is not an IP or IP:port for exactly that reason. |
| DNS attempts per query (`-retry`) | 3, hardcoded by the runner. dnsx's own default is 2. | 1 to 10 | The trade between speed and false negatives on a lossy path. Because the runner drops any domain whose invocation fails and still reports the scan successful, a missed answer here is invisible: the domain simply has fewer records. Raising it is cheap insurance on an unreliable uplink; lowering it to 1 roughly halves the tail latency of a large sweep. Warning: 0 IS NOT A VALID VALUE: `-retry 0` exits 1, and because the runner treats a non-zero exit as a per-domain failure and continues, a saved 0 would silently drop EVERY domain and still finish the scan as 'success'. The floor of 1 is enforced at save time rather than relying on dnsx to complain. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **DNSx** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> dnsx sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/dnsx-company/run/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/dnsx-company/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/dnsx-company/{scan_id}/dns-records` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/dnsx-company/{scan_id}/raw-results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/dnsx-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/dnsx-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/scopetarget/{id}/scans/dnsx-company` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
