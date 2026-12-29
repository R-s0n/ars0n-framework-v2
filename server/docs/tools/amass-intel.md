---
title: Amass Intel
type: tool
summary: ASNs and network ranges the company owns.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Company: ASN and network ranges](../workflows/company/network-ranges.md) |
| Touches the target | Queries public or third-party sources (does not probe target directly) |
| Needs | No API key required |
| Gives you | network ranges |
| Upstream | https://github.com/OWASP/Amass |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Company: ASN and network ranges](../workflows/company/network-ranges.md).
2. On the **Amass Intel** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Active certificate checks (`-active`) | On. | On or off | Lets Amass connect to servers to read names from their certificates. Turn it off when the program allows passive work only. Warning: Can connect directly to the target. |
| Ports to read certificates from (`-p`) | Ports 80 and 443. | list | Add ports such as 8443 when the company serves TLS elsewhere. Only used while active certificate checks are on. |
| DNS queries at the same time (`-max-dns-queries`) | The built-in limit of Amass. | 1 to 20000 | Lower it on a weak connection. A search by company name sends few DNS queries, so this rarely needs a change. Warning: A very low value slows the scan down. |
| DNS resolvers (`-r`) | The built-in list of Amass. | list | Set your own servers when public ones are blocked on your network. Warning: If these servers do not answer, the scan finds nothing and still finishes. File names and 127.0.0.1 are refused. |
| Time limit (`-timeout`) | 60 minutes. | 1 to 1440 minutes | The scan is stopped after this time and keeps the ranges it has found so far. Raise it for a very large company. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Amass Intel** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

### Ranges from RIPEstat

The lists Amass Intel works from are not always up to date. So when it has found a company's networks (ASNs), the framework asks [RIPEstat](https://stat.ripe.net) which ranges those networks announced on the internet in the last two weeks. Ranges that Amass Intel did not find itself are added with **RIPEstat** as their source.

A network can announce a large range and smaller parts of it. Both are listed, and the port scan checks each address once.

## Speed and safety

> [!WARNING]
> Amass Intel queries external public or keyed sources rather than probing the target directly. Keep API rate limits in mind and only work on targets you are authorized to test.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `GET` | `/api/amass-intel-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/amass-intel-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/amass-intel/network-range/{id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/amass-intel/run` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/amass-intel/scan/{scan_id}/network-ranges` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/amass-intel/{scanID}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/amass-intel/{scan_id}/asn` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/amass-intel/{scan_id}/networks` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
