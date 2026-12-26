---
title: Metabigor
type: tool
summary: ASN and IP range intelligence from open sources.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Company: ASN and network ranges](../workflows/company/network-ranges.md) |
| Touches the target | Queries public or third-party sources (does not probe target directly) |
| Needs | No API key required |
| Gives you | network ranges |
| Container | `ars0n-framework-v2-metabigor-1` |
| Upstream | https://github.com/j3ssie/metabigor |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Company: ASN and network ranges](../workflows/company/network-ranges.md).
2. On the **Metabigor** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Store IPv6 CIDRs discovered by Metabigor | ON, and hardcoded. metabigor returns IPv6 CIDRs (measured: 2607:6bc0::/48) and the parser's character class accepts them, so they are written to metabigor_network_ranges and flow through to consolidated_network_ranges. | On or off | A framework-level switch with no flag. Every IPv6 range stored today contributes NOTHING: generateIPsFromCIDR returns an empty slice for any CIDR that fails ip.To4(), so the ranges inflate the network-range count and the total_network_ranges figure while producing zero probed hosts. Warning: Turning it OFF discards real assets the moment the IP/port scanner learns IPv6, and nothing would remind anyone the switch is there. The better fix is to teach generateIPsFromCIDR about IPv6, or at minimum to log a skip, rather than to hide the ranges. Note the asymmetry: amass intel ALSO emits IPv6 CIDRs and its parser silently drops them, so the two tools already disagree about whether IPv6 exists. |
| Retries per upstream request (`--retry`) | 3, per metabigor's global flags. The runner passes nothing, so 3 applies. | 0 to 10 | `net --org` is one request to one upstream source, and the whole scan takes under a second. When that source is flaky or rate limiting, retries are the difference between a company having no ranges and appearing to have none, and raising them costs almost nothing. Warning: 0 is accepted and does not error. On a genuinely flaky upstream it turns a transient failure into `No result found for: <org>`, which becomes zero rows and status 'success' - indistinguishable from the real coverage gaps this tool measurably has (Shopify and Atlassian both return nothing from `net`). |
| If nothing is found, retry with spaces removed from the company name | ON, and hardcoded. The runner counts parseable result lines; if the count is 0 and the company name contains a space it re-runs the whole command with the spaces stripped and keeps whichever attempt produced results. | On or off | Real, undocumented behaviour that changes what a scan searches for, and nothing in the UI says it happened. 'Acme Corp' silently becoming 'AcmeCorp' is sometimes the fix and sometimes a different company. A framework-level switch, so it carries no flag. Warning: The retry doubles the substring-matching surface. `--org` matches AS descriptions by SUBSTRING and was MEASURED returning an unrelated Australian company's /21 for a US company's name; a de-spaced name matches even more descriptions, and every matched range is later dialled by the on-prem port scanner with no confirmation step in between. Turning it off is a coverage cut for companies whose AS description is written without spaces. |
| Upstream request timeout (`--timeout`) | 40. metabigor's help says only `--timeout int timeout (default 40)` and does not name the unit. | 5 to 600 seconds (UNIT NOT STATED BY --help) | The only bound on how long the network-discovery phase can block if the upstream hangs. Worth raising on a slow or proxied network, worth lowering when an operator wants the Company workflow to fail fast. Warning: UNIT UNVERIFIED, AND NO OBSERVABLE EFFECT AT NORMAL SPEEDS: `--timeout 1` and the default 40 both returned exactly 1032 Cloudflare ranges in under a second. A low value was never proven to truncate anything, so do not present this as a safety valve that has been shown to work. Whatever it truncates, it truncates silently: metabigor exits 0 either way. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Metabigor** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> Metabigor queries external public or keyed sources rather than probing the target directly. Keep API rate limits in mind and only work on targets you are authorized to test.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/metabigor-asn/run` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/metabigor-company/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/metabigor-company/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/metabigor-company/{scan_id}/asn` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/metabigor-company/{scan_id}/networks` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/metabigor-ip/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/metabigor-ip/{scan_id}/intelligence` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/metabigor-netd/run` | Target editor, owner, or admin (api:write) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
