---
title: GoSpider
type: tool
summary: URLs and subdomains crawled from pages and JavaScript.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Wildcard: JavaScript and link discovery](../workflows/wildcard/javascript-discovery.md); [URL: Live target crawling](../workflows/url/live-crawling.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | subdomains, endpoints |
| Container | `ars0n-framework-v2-gospider-1` |
| Upstream | https://github.com/jaeles-project/gospider |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Wildcard: JavaScript and link discovery](../workflows/wildcard/javascript-discovery.md).
2. On the **GoSpider** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Timeout per host (minutes) | `20` | 1 to 240 | Applies to each host separately. |
| Concurrent (-c) | `10` | 1 to 100 | Concurrent requests per site. |
| Threads (-t) | `2` | 1 to 50 | Number of worker threads. |
| Delay (s) | `0` | 0 to 60 | Fixed delay in seconds between requests. |
| Random extra delay (s) | `0` | 0 to 60 | Random additional delay in seconds. |
| Depth | `5` | 0 to 20 | Zero means infinite recursion. |
| Timeout (s) | `10` | 1 to 120 | Per-request timeout in seconds. |
| Crawl sitemap.xml | `On` | On or off | Reads sitemap.xml for seed URLs. |
| Crawl robots.txt | `On` | On or off | Reads robots.txt for disallowed or listed paths. |
| Parse JavaScript | `On` | On or off | Extracts links and subdomains from JS files. |
| Third-party sources (-a) | `On` | On or off | Includes URLs from third-party archives. |
| Include subdomains from third parties | `Off` | On or off | Keeps subdomains returned by third-party sources. Hosts that are not in scope yet are listed for you to allow, not crawled. |
| Crawl third-party URLs too (-r) | `Off` | On or off | Actively crawls URLs returned from archives. |
| Blacklist regex | `Empty` | text | Regex of URLs to skip. |
| Whitelist regex | `Empty` | text | Regex of URLs to keep. |
| Whitelist domain | `Empty` | text | Restrict crawling to one domain. |
| User-Agent | `Empty` | text | Override HTTP User-Agent string. |
| HTML only (`-B`) | Off. | On or off | Follows the links in the HTML and nothing else. This is the fastest crawl. Warning: Turns off JavaScript, robots.txt, sitemap.xml and all third-party sources, whatever you set for them. |
| Cookie (`--cookie`) | None. | string | Sent with every request, written as name=value; name2=value2. With a session cookie the crawl also reaches pages behind the login. Warning: Stored with this target's settings and visible to anyone who can open them. |
| Page sizes to ignore (`-L`) | No page is ignored. | string | Ignores pages of exactly this many bytes. Use it when the target answers every wrong URL with the same page. Separate several sizes with commas. Warning: Real pages of the same size are ignored too. |
| Extra headers (`-H`) | The custom header from Settings, if there is one. | list | Sends these headers with every request, written as Name: value. The one from Settings is sent as well, unless a header here has the same name. Warning: Stored with this target's settings and visible to anyone who can open them. |
| Do not follow redirects (`--no-redirect`) | Off. Redirects are followed. | On or off | Turn it on when every host redirects to the same page. |
| HTTP proxy (`-p`) | No proxy. | string | Sends the crawl through this proxy, such as Burp or Caido. Warning: The address is used inside the container, where 127.0.0.1 is the container itself. If the proxy does not answer, the scan finds nothing. |
| Follow every URL that contains the host name (`--subs`) | Off. Only URLs on the crawled host are followed. | On or off | Also follows hosts below the crawled one, such as a.www.example.com. Other subdomains found in pages are stored either way. Warning: A URL on another site that has the host name anywhere in it is followed too. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **GoSpider** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> GoSpider sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `GET` | `/api/gospider-url-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/gospider-url-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/gospider-url/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/gospider-url/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/gospider/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/gospider/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/gospider` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/gospider-url` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
