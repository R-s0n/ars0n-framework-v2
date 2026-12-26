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
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Ports used to decide a host is alive | 80, 443, 22, 21, 25, 53, 110, 995, 993, 143. isHostAlive tries them in order and returns true on the first successful connect. | list | This is the gate. An address that does not answer on one of these ports is never port scanned, never probed for a web service and never appears in discovered_live_ips. Every other setting in this tool operates on what this list lets through. Warning: A LIVE HOST ON A PORT OUTSIDE THIS LIST IS RECORDED AS DEAD AND NOTHING SAYS SO. Not hypothetical and not avoided by the default: 8080, 8443 and 3000 are all in webPorts and NONE of them is here, so a host serving only on 8443 is discarded before the port scanner that would have found it ever runs. 445 and 3389 are absent too, so Windows infrastructure with the usual ports filtered vanishes entirely. An EMPTY list makes isHostAlive return false for every address, which is a scan that reports success with zero live IPs, so at least one port is required. Every port ADDED costs up to hostProbeTimeout per dead address, because the loop is sequential. |
| Connect timeout per host-discovery port | 1000 (one second). Applied PER PORT, not per host: the runner's own comment says 'Use the timeout directly per port - no division needed'. | 100 to 10000 milliseconds | It is the deadline that decides alive from dead. On a target in another region, behind a firewall that delays rather than rejects, or on a loaded appliance, one second is genuinely marginal. Warning: TWO-SIDED AND BOTH SIDES ARE SILENT. Too low and a live host whose SYN-ACK arrives at 1.2s is recorded as dead, with no retry, no log, and no distinction from a host that refused. Too high and the cost multiplies by the length of hostDiscoveryPorts because the loop is sequential: measured, a black-holed address costs exactly 10.004s at the 1s default, so 3s would make a fully dead /24 take about three minutes at the default concurrency. There is no retry anywhere in this scanner, so a single dropped SYN is a permanently dead host. |
| Addresses probed simultaneously during host discovery | 50, from getDefaultScanConfig, used as the semaphore in discoverLiveIPs. | 1 to 1000 | The only lever on how long phase one takes. Measured, a dead address costs 10s, so a dead /24 is roughly a minute at the default and about six seconds at 500. Warning: IT CAN CAUSE MISSED HOSTS INDIRECTLY, WHICH IS WHY IT IS NOT SIMPLY A SPEED KNOB. Every unit of concurrency is an outbound TCP connection from the api container. Push it high enough to exhaust ephemeral ports, file descriptors or the docker bridge's conntrack table and the dial errors that come back are INDISTINGUISHABLE from 'port closed', so live hosts are recorded as dead and the scan still reports success. It also directly increases the traffic a target's IDS sees. Note separately that the goroutines are spawned before acquiring the semaphore, so this value bounds sockets, not memory. |
| Live hosts port-scanned simultaneously (NOTE: not ports) | 20, from getDefaultScanConfig, used as the semaphore in discoverLiveWebServers. | 1 to 500 | The lever on how long phase two takes. With 40 ports per host at a hardcoded 10 concurrent, plus a sequential HTTP probe per open port, phase two is usually the longer of the two phases on a network with many live hosts. Warning: THE NAME IN THE SOURCE IS A LIE AND IT MUST NOT BE COPIED INTO THE UI. Measured: this semaphore gates GOROUTINES PER IP; the concurrency of ports within one IP is a SEPARATE hardcoded 10 that this value does not touch. Peak in-flight dials in phase two is therefore this value times 10, so the default 20 is really 200 sockets, and an operator who sets it to 200 thinking they are allowing 200 ports at once is asking for 2000. Same socket-exhaustion-becomes-false-negatives risk as maxConcurrentIps. |
| Maximum addresses probed per network range | 254, from getDefaultScanConfig. discoverLiveIPs applies it as ips[:254], taking the FIRST 254 addresses in ascending order. | 1 to 65534 | This one number decides how much of the company's network is looked at. It is the difference between a Company workflow that covers a /16 and one that covers the first 0.4% of it, and an experienced operator will change it in both directions: up for thorough coverage, down for a fast first pass. Warning: THE SINGLE BIGGEST WAY THIS SCAN MISSES LIVE HOSTS, AND IT ALREADY DOES SO AT THE DEFAULT. Measured: a /23 yields 510 addresses of which 254 are scanned, so the whole of the second /24 is never touched; a /16 yields 65534 of which 254 are scanned. The scan then reports 'success' with total_network_ranges equal to processed_network_ranges, which reads as complete coverage, and the truncation is logged to the server log only. Raising it is not free: a dead address costs ten seconds, and the goroutines are spawned before the semaphore is acquired. |
| Connect timeout per scanned port | 1000 (one second), used on every dial inside scanTCPPorts. | 100 to 10000 milliseconds | Separate from hostProbeTimeout on purpose: host discovery is a cheap yes/no over ten ports, the port scan is 40 ports on a host already known to answer, so the two deserve different budgets. Warning: Too low and an open port that is slow to complete the handshake reads as closed, so a real web server is lost even though its host was correctly identified as alive. There is no retry. The cost of raising it is bounded rather than multiplicative here, because scanTCPPorts runs its ports at a hardcoded 10 at a time: 40 ports is 4 waves, so the worst case per IP is about 4 times this value. |
| Ports scanned in detail on a live host | 40 ports: 80, 443, 8080, 8443, 8000, 8001, 8008, 8888, 9000, 9001, 9080, 9443, 3000, 3001, 4000, 4001, 5000, 5001, 7000, 7001, 10000, 10001, 8090, 8181, 8009, 8006, 8005, 8002, 8007, 8200, 8500, 9090, 9200, 9300, 5432, 3306, 1433, 27017, 6379, 11211. | list | The whole of the tool's discovery surface once a host is known to be alive. Note that the default already includes ten non-web ports (Postgres, MySQL, MSSQL, Mongo, Redis, memcached, Elasticsearch); those are dialled, found open, then handed to a function that will almost always fail to speak HTTP to them, so they cost time and produce no rows. Warning: ADDING A PORT HERE DOES NOT MAKE HOSTS THAT ONLY LISTEN ON IT DISCOVERABLE, because they are eliminated one phase earlier by hostDiscoveryPorts. Widening this list while believing coverage widened is the specific mistake this screen exists to prevent, which is why the save endpoint reports the mismatch. An EMPTY list makes the port scan return nothing for every host while the scan still reports success. Note also that total_ports_scanned on the scan row is computed as live IPs times this list's length rather than counted, so it is an assumption, not a measurement. |
| HTTP request timeout when identifying a web service | 5000 (five seconds), used as http.Client.Timeout in checkForWebService. | 500 to 60000 milliseconds | The deadline on the only request that produces a row in live_web_servers. Slow applications, cold-start containers and appliances with expensive TLS handshakes routinely take longer than five seconds to first byte. Warning: A SLOW WEB SERVER IS DROPPED ENTIRELY, NOT RECORDED AS SLOW. checkForWebService returns nil when both http and https time out and the open port is not written anywhere else, so a working application that answers in six seconds leaves no trace at all. Raising it is expensive in a way that is easy to miss: measured, the loop over an IP's open ports is SEQUENTIAL and each port tries http then https, so the worst case per IP is (open ports) x 2 x this value. At 15s an IP with 40 open ports could occupy a worker for 20 minutes. |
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
