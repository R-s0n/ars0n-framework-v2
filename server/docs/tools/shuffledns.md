---
title: ShuffleDNS
type: tool
summary: Brute-force subdomains with a wordlist and fast resolvers.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Wildcard: Brute force](../workflows/wildcard/brute-force.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | subdomains |
| Container | `ars0n-framework-v2-shuffledns-1` |
| Upstream | https://github.com/projectdiscovery/shuffledns |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Wildcard: Brute force](../workflows/wildcard/brute-force.md).
2. On the **ShuffleDNS** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Names per batch (`-batch-size`) | 500000. | 1000 to 5e+06 | Lower it if the container runs out of memory with a large wordlist. Higher values are a little faster. |
| DNS lookups at the same time (`-t`) | The ShuffleDNS limit from Settings, 10000 by default. The run that uses the CeWL wordlist always starts from 10000. | 1 to 50000 | Lower it when your connection or the resolvers cannot keep up. A value here wins over the one in Settings. Warning: This is the number of open lookups, not queries per second. A very small number such as 10 makes the scan take many hours. |
| Extra massdns arguments (`-mcmd`) | None. | string | Passes arguments to massdns, the program that does the lookups. For example, -i 1000 waits one second before it repeats a lookup. Warning: A wrong argument can end the scan without results and without an error. |
| Resolver list (`-r`) | The included list of 117 public resolvers. | /app/wordlists/resolvers.txt | The file with the DNS servers to use. Warning: If none of the servers in the list answers, the scan finds nothing. |
| Keep messages from massdns (`-retain-stderr`) | Off. | On or off | Adds the messages of the DNS program to the scan log. Turn it on when a scan finds nothing and you want to know why. |
| Retries (`-retries`) | 5. | 0 to 10 | How often a lookup without an answer is repeated. Lower it if you use a fast, reliable resolver. |
| Strict wildcard check (`-sw`) | Off. Only suspicious names are checked. | On or off | Checks every name against wildcard DNS. Turn it on when the target answers for any name and the results fill up with names that do not exist. Warning: Sends more DNS queries, so the scan takes longer. |
| Trusted resolver list (`-tr`) | The resolver list above is used for this too. | path | The path of a file with servers you trust. They confirm every name that was found. Put the file in docker/shuffledns/wordlists and enter /app/wordlists/ plus its name. Warning: If the file is missing or empty, the scan finds nothing. |
| Wildcard checks at the same time (`-wt`) | 250. | 1 to 1000 | Only worth changing together with the strict wildcard check. Lower it to send less DNS traffic. |
| Wordlist (`-w`) | The included list of about 420,000 names. | /app/wordlists/all.txt | The names to try. This decides how much the scan finds and how long it takes. The run that uses the CeWL wordlist ignores this setting. |
| Global rate limit (Settings, Rate limits) | `10000` | 1000 to 20000 | DNS names looked up at the same time. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **ShuffleDNS** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> ShuffleDNS sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `GET` | `/api/scopetarget/{id}/scans/shuffledns` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/shuffledns/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/shuffledns/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
