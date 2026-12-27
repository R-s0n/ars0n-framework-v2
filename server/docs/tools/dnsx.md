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
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Leave out the raw answers (`-or`) | Off. The raw answers are stored with each domain. | On or off | Makes the stored results smaller. The records themselves are the same. |
| A records (IPv4) (`-a`) | On. | On or off | Finds the IPv4 addresses of each domain. Warning: The company's list of IP addresses is built from these records. Without them that list and many cloud matches are missing. |
| AAAA records (IPv6) (`-aaaa`) | On. | On or off | Finds the IPv6 addresses of each domain. |
| CNAME records (`-cname`) | On. | On or off | Shows which cloud or hosting service a name points to. Warning: Without them, cloud services and possible subdomain takeovers are missed. |
| MX records (`-mx`) | On. | On or off | Shows the mail provider of each domain. |
| NS records (`-ns`) | On. | On or off | Shows which name servers a domain uses. Warning: Without them you cannot see domains that point to a name server the company no longer controls. |
| PTR records (`-ptr`) | On. | On or off | Looks up the name that belongs to an address. A domain rarely has one, so you can turn it off to save time. |
| SRV records (`-srv`) | On. | On or off | Shows where services such as chat or phone systems run. A root domain rarely has one, so you can turn it off to save time. |
| TXT records (`-txt`) | On. | On or off | Shows mail rules and proof of ownership entries, which name many of the services a company uses. |
| DNS resolvers (`-r`) | The built-in list of dnsx, such as Google, Cloudflare and Quad9. | list | Set your own servers when public ones are blocked on your network or give wrong answers. Warning: If these servers do not answer, the scan finds nothing and still finishes. File names and 127.0.0.1 are refused. |
| Tries for each lookup (`-retry`) | 3. | 1 to 10 | Raise it on an unreliable connection. Lower it to finish a large scan sooner. Warning: With fewer tries, a slow answer is missed. |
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
