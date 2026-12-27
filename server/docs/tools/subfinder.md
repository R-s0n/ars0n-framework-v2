---
title: Subfinder
type: tool
summary: Passive subdomain enumeration from 40+ sources.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Wildcard: Subdomain scraping](../workflows/wildcard/subdomain-scraping.md) |
| Touches the target | Queries public or third-party sources (does not probe target directly) |
| Needs | No API key required |
| Gives you | subdomains |
| Container | `ars0n-framework-v2-subfinder-1` |
| Upstream | https://github.com/projectdiscovery/subfinder |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Wildcard: Subdomain scraping](../workflows/wildcard/subdomain-scraping.md).
2. On the **Subfinder** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Active mode: keep only subdomains that resolve (`-nW`) | Off: every name any source reports is emitted, resolving or not. | On or off | Makes subfinder DNS-resolve each candidate and drop the dead ones, which is exactly what you want before feeding httpx, and it stops the consolidation step being flooded with junk. Warning: The biggest result-count cliff in the tool. VERIFIED: -nW took example.com from 23362 to EXACTLY 1. That is arguably correct there, but on a target where DNS is slow, filtered or blocking the container it looks identical to 'found nothing', exit 0. It is also much slower. |
| Use all sources (slow) (`-all`) | Off: subfinder uses its curated default set. | On or off | Turns on the sources subfinder normally holds back for being slow or low signal. Warning: MEASURED AS A NET LOSS with no provider keys configured. `-all -stats` showed 31 of 50 sources included-but-skipped for missing keys, waybackarchive burned its full 30s and errored, and the run returned 5003 subdomains against a 23362 baseline because the slow sources ate the maxTime budget. Do not present this as 'more results'. It is worth enabling only once provider keys exist, and maxTime must be raised at the same time. |
| Exclude bare IPs from results (`-ei`) | Off: IP literals a source returns are kept. | On or off | Keeps IP literals out of the subdomain table. That matters specifically here: an IP literal reaching a downstream archive lookup is a known defect class in this framework's URL discovery pipeline. Warning: Low. It only removes rows that are not hostnames. |
| Exclude these sources (`-es`) | Unset: nothing excluded. | alienvault, anubis, bevigil, bufferover, builtwith, c99, censys, certspotter, chaos, chinaz, commoncrawl, crtsh, digitalyama, digitorus, dnsdb, dnsdumpster, dnsrepo, domainsproject, driftnet, fofa, fullhunt, github, hackertarget, hudsonrock, intelx, leakix, merklemap, netlas, onyphe, profundis, pugrecon, quake, rapiddns, reconeer, redhuntlabs, robtex, rsecloud, securitytrails, shodan, sitedossier, submd, thc, threatbook, threatcrowd, urlscan, virustotal, waybackarchive, whoisxmlapi, windvane, zoomeyeapi | Safer than sources for the common real need, which is dropping one source that is rate-limiting or banning you while the rest of the default set still runs. Warning: An unknown name is accepted silently: `-es notarealsource` exited 0 and still returned 9023 results, so a typo here fails OPEN and the source you meant to exclude keeps running. Excluding enough sources still reaches zero results with exit 0. |
| Drop subdomains matching (`-f`) | Unset: nothing is dropped. | list | Blacklist counterpart to matchSubdomains, useful to strip a known-noisy CDN or parked branch. Verified: -f www.example.com removed only the match. Warning: Safer than the whitelist because it fails open, but a broad entry still deletes findings before they are ever stored, with exit 0 and no record of what was removed. Mostly redundant with the framework's own downstream filtering. |
| Keep only subdomains matching (`-m`) | Unset: nothing is filtered out. | list | Narrows a huge result set to one branch of the namespace. Verified: -m www.example.com returned exactly 1 line. Warning: SILENT-NOTHING BY CONSTRUCTION, and the loudest warning on this screen. A pattern matching nothing produces empty stdout and exit 0, which the runner records as 'completed / No results found'. This is a whitelist and it is trivially set wrong. The framework already consolidates and filters subdomains downstream, so filtering at the tool destroys evidence for no gain. |
| Total enumeration budget (`-max-time`) | 10 minutes. The runner passes nothing, so every wildcard subfinder scan can already block for up to 10 minutes. | 1 to 120 minutes | The hard stop on the whole run. Anyone enabling allSources or a low rateLimit must raise this or they are paying for sources that never get to report. Warning: A guillotine, not a graceful finish: when the clock expires subfinder prints what it has and exits 0, so every truncated run is indistinguishable from a complete one. |
| Per-provider rate limits (provider=count/unit) (`-rls`) | Unset: subfinder applies its built-in table (github=30/m, securitytrails=1/s, shodan=1/s, virustotal=4/m, hackertarget=2/s, waybackarchive=15/m and others). | list | Better than the global rate limit for the real problem, which is one specific provider throttling you while the rest are fine. Format is provider=count/unit where unit is s, m or ms. Verified: `-rls hackertarget=1/s,crtsh=5/m` exited 0 with 5090 results. Warning: The one option in this tool that fails LOUDLY: `-rls hackertarget=notanumber` exits 2 with a parse error. Still worth validating the shape before saving, since an exit 2 is recorded as a scan error rather than as a config error. |
| HTTP proxy (`-proxy`) | Unset: subfinder connects directly from the container. | string | Route source traffic through Burp or Caido for inspection, or through an egress proxy when the host IP is burned. The only network-path flag subfinder offers. Warning: THE SINGLE MOST DANGEROUS OPTION IN THIS WORKFLOW. VERIFIED: `-proxy http://127.0.0.1:9999` with nothing listening produced 0 subdomains and EXIT 0 with completely empty stderr; a -stats re-run confirmed every source errored with 0 results. Combined with the runner's -silent that becomes status 'completed', stderr 'No results found': a scan that made zero successful requests, stored identically to a clean one. Note also that 127.0.0.1 means the SUBFINDER CONTAINER, not your host, so pasting a local Burp address hits this exact failure. Loopback is refused on save. |
| Global rate limit (`-rl`) | 0 means unlimited. The runner passes nothing today, so subfinder is globally unthrottled and relies on its per-provider defaults. | 0 to 10000 requests/sec | The most-requested knob for anyone who has had a free source ban their IP. Verified working with -rl 5. This is also the flag the ORPHANED user_settings.subfinder_rate_limit (default 20) was meant to drive: that setting has zero callers anywhere in the repo, so a user can set it today and it does nothing. Warning: A value of 1 will not zero the scan; it will silently truncate it against maxTime, because sources that have not finished when the clock runs out are dropped with exit 0. |
| Recursive-capable sources only (`-recursive`) | Off: both recursive and non-recursive sources run. | On or off | Intended for feeding deep multi-level enumeration. Genuinely useful only when provider keys are present. Warning: THE WORST OPTION IN THIS TOOL. VERIFIED: it took example.com from 23362 subdomains to EXACTLY ZERO, exit 0, stdout empty, which the runner would record as 'completed / No results found'. -stats showed why: the recursive-capable set collapses to six sources, five of which were skipped for missing keys, and of the rest crtsh logged 2 errors, driftnet 4, leakix hung 21s then errored, and virustotal made 0 requests. |
| Resolver concurrency (`-t`) | 10 concurrent goroutines. | 1 to 500 | The speed lever for active mode on a large candidate set. Verified clean with -nW -t 50. Warning: Help text is explicit that this is '(-active only)': it does absolutely nothing unless activeOnly is on, so the UI greys it out. Very high values will also hammer whatever resolver is configured. |
| DNS resolvers for active mode (`-r`) | Unset: subfinder uses its built-in resolver list. | list | Useful when the container's default resolvers are being rate-limited or poisoned. Verified: `-nW -r 1.1.1.1,8.8.8.8 -t 30` resolved correctly. Warning: VERIFIED SILENT-NOTHING: `-nW -r 127.0.0.1` returned 0 subdomains and exited 0 with empty stderr. One fat-fingered IP turns every future scan into a clean-looking zero. Loopback is refused on save for that reason. |
| Only use these sources (`-s`) | Unset: subfinder runs its default set (every key-free source, plus any keyed source that has a key). A baseline run against example.com returned 23362 subdomains. | alienvault, anubis, bevigil, bufferover, builtwith, c99, censys, certspotter, chaos, chinaz, commoncrawl, crtsh, digitalyama, digitorus, dnsdb, dnsdumpster, dnsrepo, domainsproject, driftnet, fofa, fullhunt, github, hackertarget, hudsonrock, intelx, leakix, merklemap, netlas, onyphe, profundis, pugrecon, quake, rapiddns, reconeer, redhuntlabs, robtex, rsecloud, securitytrails, shodan, sitedossier, submd, thc, threatbook, threatcrowd, urlscan, virustotal, waybackarchive, whoisxmlapi, windvane, zoomeyeapi | Lets an operator cut a single misbehaving or noisy source, or run one fast source for a quick look. Warning: TWO MEASURED SILENT-NOTHING PATHS. `-s crtsh` alone: exit 0, stdout empty, 23362 results became 0, and -stats showed crtsh made 1 request and logged 2 errors. And a TYPO IS SILENTLY DROPPED when it is not the only name: `-s crtsh,notarealsource` exited 0 and ran only crtsh with no warning. Only an all-invalid list fails loudly. Names are therefore validated against the source list on save rather than accepted as free text. |
| Per-source timeout (`-timeout`) | 30 seconds. | 10 to 600 seconds | Chronically slow sources (crt.sh and waybackarchive are the usual offenders) can otherwise eat the whole enumeration budget. Raising it helps on a big domain; lowering it makes a scan predictable. Warning: Cutting it silently discards whatever had not answered yet. VERIFIED: -timeout 1 returned 3802 subdomains against a 23362 baseline, exit 0, with no error emitted anywhere and no signal in the stored stderr. The floor is 10 for that reason. |
| Global rate limit (Settings, Rate limits) | `0` | 0 to 100 | Requests per second to each source. 0 leaves this to Subfinder. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Subfinder** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> Subfinder queries external public or keyed sources rather than probing the target directly. Keep API rate limits in mind and only work on targets you are authorized to test.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `GET` | `/api/scopetarget/{id}/scans/subfinder` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/subfinder/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/subfinder/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
