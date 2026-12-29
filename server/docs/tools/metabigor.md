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
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Keep IPv6 ranges | On. | On or off | Stores the IPv6 ranges next to the IPv4 ones. Turn it off for a shorter list. Warning: The port scan that follows covers IPv4 only. |
| Retries (`--retry`) | 3. | 0 to 10 | How often a failed request is repeated. Raise it when the data source is unreliable. Warning: With 0, a short outage looks like a company without network ranges. |
| Try the name without spaces | On. | On or off | If the company name finds nothing, the search runs again with the spaces removed, so Example Corp becomes ExampleCorp. Warning: The shorter name can match other companies. Check the ranges before you scan them. |
| Request time limit (`--timeout`) | 40 seconds. | 5 to 600 seconds | How long to wait for the data source. Raise it on a slow connection. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Metabigor** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

### Ranges from RIPEstat

The lists Metabigor works from are not always up to date. So when it has found a company's networks (ASNs), the framework asks [RIPEstat](https://stat.ripe.net) which ranges those networks announced on the internet in the last two weeks. Ranges that Metabigor did not find itself are added with **RIPEstat** as their source.

A network can announce a large range and smaller parts of it. Both are listed, and the port scan checks each address once.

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
| `DELETE` | `/api/metabigor/network-range/{id}` | Target editor, owner, or admin (api:write) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
