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
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Permutation chunk size (`-batch-size`) | 500000, shuffledns' own default. The runner passes nothing. | 1000 to 5e+06 | v1.2.1 streams the permutation set in chunks and logs each one ('Processing chunk 1 (3 permutations...)'). Smaller chunks cap peak memory on a big wordlist plus a big permutation set; larger chunks are faster. Verified accepted with -batch-size 1000. |
| Concurrent massdns resolves (`-t`) | The domain scan passes -t from GetShuffleDNSRateLimit(), whose default is 10000, which is also shuffledns' own default. The CeWL-fed run at bruteForceUtils.go:701 passes NO -t at all and therefore always runs at 10000 whatever is set here. | 1 to 50000 | The only pacing lever shuffledns has, and it is IN-FLIGHT CONCURRENCY, NOT QUERIES PER SECOND. shuffledns groups it under a rate-limit heading, but its own help says 'Number of concurrent massdns resolves (default 10000)' and it maps onto massdns -s/--hashmap-size, 'Number of concurrent lookups. (Default: 10000)'. Warning: THE FRAMEWORK CALLS THIS A RATE LIMIT EVERYWHERE and it is not one: GetShuffleDNSRateLimit, the shuffledns_rate_limit column and the Settings slider all use that word. Keep that wording and an operator will type 10 meaning 10 queries per second and get a 1000x slowdown across a 420,112-line wordlist. It is also shadowed: a per-target value here and the global setting will displace one another unless precedence is decided. And it covers only one of the two call sites. |
| Extra massdns arguments (`-mcmd`) | Unset. | string | The escape hatch to massdns itself, which has knobs shuffledns does not surface: -i/--interval (ms between repeat resolves, default 500), -c/--resolve-count (default 50), --sticky and --socket-count. An operator tuning against an aggressive authoritative server will reach for these. Verified accepted: `-mcmd '-s 500'` ran cleanly and still resolved www.example.com. Warning: FREE-TEXT PASSTHROUGH INTO ANOTHER BINARY'S ARGV. A malformed value can make massdns fail while shuffledns still exits 0 with no results. Any run with a non-empty massdnsArgs that produced zero output is suspect, not clean, and should be treated that way rather than stored as a completed scan. |
| Resolver list (`-r`) | The runner hardcodes /app/wordlists/resolvers.txt, 117 resolvers, shipped in the image. | /app/wordlists/resolvers.txt | Public resolvers are the main source both of false positives (poisoned or NXDOMAIN-hijacking resolvers that wildcard everything) and of a scan being throttled to nothing. An operator with a local unbound or a known-clean list will always want to point at it. Warning: A list that is empty or all-dead produces zero resolutions and shuffledns still exits 0, the same silent-clean shape as the wordlist. Validate non-empty and, ideally, resolve one known-good name through it before the real run. |
| Capture massdns stderr (`-retain-stderr`) | Off, so massdns stderr is discarded. shuffledns' own help says 'default: discard'. | On or off | THE DIRECT ANTIDOTE TO THE SILENT-CLEAN PROBLEM IN THIS TOOL. With it on, a run that resolved nothing because the resolvers were refusing has evidence attached instead of looking like a clean scan. Verified accepted. Arguably it should be runner-owned and always on rather than optional. |
| DNS retries (`-retries`) | 5, shuffledns' own default. The runner passes nothing. | 0 to 10 | Against a lossy resolver pool, retries are the difference between finding a subdomain and not. Against a fast local resolver they are wasted time. Verified accepted with -retries 2. |
| Strict wildcard check (`-sw`) | Off. shuffledns wildcard-checks only the subset it considers suspicious. | On or off | The whole point of this workflow is targets that answer *.domain. On a target with a wildcard A record the non-strict check leaks junk into the subdomain table, which then feeds httpx, gospider, subdomainizer and everything downstream. Verified accepted: the run logged 'Started filtering wildcards for www.example.com' twice with -sw set. |
| Trusted resolver list (`-tr`) | Unset. shuffledns falls back to using the -r list for the wildcard confirmation pass as well. | path | The correct fix for false positives from a large public resolver pool: brute force fast and wide with the untrusted list, then confirm every hit against a handful of resolvers you actually trust. Verified accepted: `-tr /tmp/tr.txt` containing 8.8.8.8 and 1.1.1.1 ran cleanly and still produced www.example.com. Warning: Same container-path constraint as the wordlist, and the same silent-clean failure if the file is missing or empty. The runner has to write this file into the container before it can be used at all. |
| Concurrent wildcard checks (`-wt`) | 250, shuffledns' own default. The runner passes nothing. | 1 to 1000 | Only worth touching alongside strictWildcard: strict checking on a large result set is its own burst of DNS traffic and this is what bounds it. Verified accepted with -wt 10. |
| Wordlist (`-w`) | The runner hardcodes /app/wordlists/all.txt, which is 420,112 lines. The operator is never offered anything else today. | /app/wordlists/all.txt | THIS IS THE BRUTE FORCE. 420k names against a slow or rate-limited authoritative server is a multi-hour run; a 5k top-names list is minutes. It is the single biggest cost and coverage dial in the workflow. /app/wordlists is a BIND MOUNT of ./docker/shuffledns/wordlists (docker-compose.yml:161-162), so files dropped in on the host appear in the container immediately, which is what makes this a real setting rather than a fixed path. Warning: VERIFIED SILENT-NOTHING, TWICE OVER. shuffledns v1.2.1 exits 0 with empty stdout when the path does NOT EXIST, and the only evidence is a stderr line the runner then discards: `[ERR] Could not read bruteforce wordlist`. An EMPTY but existing file is worse: exit 0, empty stdout, and not one word on stderr. The runner's `if result == ""` branch at bruteForceUtils.go:287 writes status 'completed' with the literal string 'No results found', so a typo'd path is stored identically to a clean brute force. Choices lists what is actually present today; the picker must enumerate the directory INSIDE the container at request time rather than accept free text, and the runner must stat the file and refuse to launch if it is absent or zero bytes. |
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
