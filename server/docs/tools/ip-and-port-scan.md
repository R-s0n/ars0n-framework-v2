---
title: IP and port scan
type: tool
summary: Live hosts and open web ports in the network ranges.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Company: Live web servers (on-prem)](../workflows/company/live-web-servers.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | live web servers |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Company: Live web servers (on-prem)](../workflows/company/live-web-servers.md).
2. On the **IP and port scan** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Ports that show a host is alive | 80, 443, 22, 21, 25, 53, 110, 995, 993 and 143. | list | The scan first tries these ports. An address that answers on none of them is treated as offline and is not scanned further. Add ports such as 8080 or 8443 to find hosts that only serve there. Warning: Every added port makes each address without a host take longer. |
| Time to wait for a host | 1000 milliseconds for each port. | 100 to 10000 milliseconds | Raise it for hosts that are far away or slow to answer. They are missed when the limit is too short. Warning: The wait applies to every port of every address without a host, so a higher value makes the scan much longer. |
| Addresses checked at the same time | 200. | 1 to 1000 | Lower it to make the scan slower and harder to notice. Warning: A higher value rarely makes the scan faster. The framework limits new connections to what your connection can take, because live hosts are missed beyond that. |
| Live hosts scanned at the same time | 20. | 1 to 500 | Raise it to finish the port scan sooner. Up to 10 ports of each host are checked at once, so 20 hosts mean up to 200 connections. Warning: A very high value can overload your own connection, and open ports are then missed. |
| Addresses to check in each range | 65534 addresses, which is every address of a range up to a /16. | 1 to 65534 | Lower it for a quick first look at large ranges. With 254, only the first 254 addresses of each range are scanned. Warning: Addresses beyond this number are not scanned. The scan names the ranges it cut short. |
| Time to wait for a port | 1000 milliseconds. | 100 to 10000 milliseconds | Used on hosts that are known to be alive. Raise it if you expect slow servers. Warning: A port that answers too late counts as closed. |
| Ports to scan on live hosts | 40 common web and service ports, such as 80, 443, 8080, 8443 and 3000. | list | Every live host is checked on these ports, and each open one is tested for a web server. Add ports that the company uses for its applications. Warning: A host that only answers on one of these ports is found only if the port is also on the list of ports that show a host is alive. |
| Time to wait for a web server | 5000 milliseconds. | 500 to 60000 milliseconds | How long an open port has to answer a web request. Raise it for slow applications. Warning: A web server that takes longer is not listed. Higher values make hosts with many open ports slow to scan. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **IP and port scan** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> IP/Port scan sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/ip-port-scan/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/ip-port-scan/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/ip-port-scan/{scan_id}/discovered-ips` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/ip-port-scan/{scan_id}/live-web-servers` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/ip-port-scan/{scan_id}/metadata-results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/ip-port-scan/{scan_id}/metadata-scans` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/ip-port` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
