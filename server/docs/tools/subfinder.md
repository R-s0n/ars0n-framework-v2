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
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Keep only subdomains that resolve (`-nW`) | Off. Every name a source reports is kept. | On or off | Looks up each name in DNS and drops the ones without an answer. Use it when the sources return many old names. Warning: The scan takes longer, and names are lost when DNS is slow or blocked. The live web server step already sorts out dead names. |
| Use all sources (`-all`) | Off. The default sources are used. | On or off | Adds the slow sources that are normally left out. Warning: Raise the total time limit at the same time. Otherwise the slow sources use it up and you can get fewer results than before. |
| Leave out IP addresses (`-ei`) | Off. IP addresses that a source returns are kept. | On or off | Keeps the results to host names only. |
| Sources to skip (`-es`) | No source is skipped. | alienvault, anubis, bevigil, bufferover, builtwith, c99, censys, certspotter, chaos, chinaz, commoncrawl, crtsh, digitalyama, digitorus, dnsdb, dnsdumpster, dnsrepo, domainsproject, driftnet, fofa, fullhunt, github, hackertarget, hudsonrock, intelx, leakix, merklemap, netlas, onyphe, profundis, pugrecon, quake, rapiddns, reconeer, redhuntlabs, robtex, rsecloud, securitytrails, shodan, sitedossier, submd, thc, threatbook, threatcrowd, urlscan, virustotal, waybackarchive, whoisxmlapi, windvane, zoomeyeapi | Use it to drop one source that is slow or blocks you while the rest keep running. |
| Drop names that match (`-f`) | Nothing is dropped. | list | Removes matching names from the results, such as a branch full of CDN hosts. Warning: Dropped names are not stored anywhere. |
| Keep only names that match (`-m`) | Every name is kept. | list | Limits the results to one part of the target, such as names below dev.example.com. Warning: If nothing matches, the scan ends without results. You can also filter in the results window, which loses nothing. |
| Total time limit (`-max-time`) | 10 minutes. | 1 to 120 minutes | Subfinder stops after this time and keeps what it has. Raise it when you use all sources or a low rate limit. Warning: Sources that are still working when the time is up are cut off. |
| Rate limits per source (`-rls`) | Subfinder's own limits for each source. | list | Slows down one source that blocks you while the others keep their speed. Write source=count/unit, where the unit is s, m or ms, such as hackertarget=1/s. Warning: A value written differently stops the scan with an error. |
| HTTP proxy (`-proxy`) | No proxy. | string | Sends the requests to the sources through this proxy, such as Burp or Caido. Warning: The address is used inside the container, so 127.0.0.1 is refused. For a proxy on this computer use its network address, or host.docker.internal with Docker Desktop. If the proxy does not answer, the scan finds nothing. |
| Requests per second (`-rl`) | The Subfinder rate limit from Settings, by default no limit. | 0 to 10000 requests/sec | Lower it when a source starts to block you. A value here wins over the one in Settings, and 0 means no limit. Warning: With a low value the scan can reach its time limit before all sources are done. |
| Only sources that search recursively (`-recursive`) | Off. All default sources are used. | On or off | Uses the few sources that can also search below a subdomain. Warning: Most of these sources need an API key. Without keys the scan often finds nothing. |
| DNS lookups at the same time (`-t`) | 10. | 1 to 500 | Raise it to check a long list of names faster. Only used while keeping only names that resolve. |
| DNS resolvers (`-r`) | Subfinder's built-in list. | list | The servers used to check whether names resolve. Change them if the built-in ones are slow or blocked. Warning: If none of them answers, the scan finds nothing. A loopback address such as 127.0.0.1 is refused. |
| Sources to use (`-s`) | The default sources: every source that needs no key. | alienvault, anubis, bevigil, bufferover, builtwith, c99, censys, certspotter, chaos, chinaz, commoncrawl, crtsh, digitalyama, digitorus, dnsdb, dnsdumpster, dnsrepo, domainsproject, driftnet, fofa, fullhunt, github, hackertarget, hudsonrock, intelx, leakix, merklemap, netlas, onyphe, profundis, pugrecon, quake, rapiddns, reconeer, redhuntlabs, robtex, rsecloud, securitytrails, shodan, sitedossier, submd, thc, threatbook, threatcrowd, urlscan, virustotal, waybackarchive, whoisxmlapi, windvane, zoomeyeapi | Limits the scan to the sources you pick, for example for a quick look. Warning: One source alone can fail or be empty, so pick several. |
| Time limit per source (`-timeout`) | 30 seconds. | 10 to 600 seconds | Raise it for a large domain, where slow sources need longer to answer. Lower it to finish sooner. Warning: A source that has not answered in time is skipped. |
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
