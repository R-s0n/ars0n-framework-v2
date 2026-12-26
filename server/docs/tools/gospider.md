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
| Setting | Default | Range | What it does |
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
| Include subdomains from third parties | `Off` | On or off | Keeps subdomains returned by third-party sources. |
| Crawl third-party URLs too (-r) | `Off` | On or off | Actively crawls URLs returned from archives. |
| Disable redirects | `On` | On or off | Stops GoSpider from automatically following redirects. |
| Blacklist regex | `Empty` | text | Regex of URLs to skip. |
| Whitelist regex | `Empty` | text | Regex of URLs to keep. |
| Whitelist domain | `Empty` | text | Restrict crawling to one domain. |
| User-Agent | `Empty` | text | Override HTTP User-Agent string. |
| HTML content only (`-B`) | Off. | On or off | The fastest possible crawl when all you want is the HTML link graph. Warning: IT SILENTLY OVERRIDES FIVE OTHER SWITCHES. main.go:142-149 forces linkfinder, robots, otherSource, includeSubs and includeOtherSourceResult all to false, whatever the operator set, and those five still read as ON in the saved config. That is why every one of them declares this as an inert-when key, so the form greys them out rather than lying. Established by reading main.go in the installed image, not by running it. Consider not exposing this at all. |
| Cookie (`--cookie`) | Not passed by this runner at all. | string | Format is `testA=a; testB=b`. Crawling a wildcard target while authenticated reaches application pages that reference internal hostnames the anonymous shell never mentions. The URL workflow already exposes this field and additionally wires it to ffufAuthMaterial; this runner has no equivalent. Warning: A session credential stored in the wildcard_tool_settings jsonb column in plaintext, and echoed back on every read of this tool's settings. |
| Filter response lengths (`-L`) | Not passed, no length filtering. | string | crawler.go:218-228 splits the value on commas and parses each as an integer, so the format is a list like 1256,0. On a wildcard target where every non-existent host returns the same soft-404 body, filtering that one length is how you stop the crawl drowning in identical pages. Verified accepted with -L '1256,0'. Warning: It filters by EXACT byte length. Wrong by one and it filters nothing; right on a page you actually wanted and it removes real content with no indication. Non-numeric entries are silently ignored by the parse loop, so a typo degrades to no filter rather than to an error. |
| Extra headers (`-H`) | The runner appends a single --header only when the framework's global custom header setting is non-empty. | list | Repeatable (help says `-H, --header stringArray`), and the only route for an Authorization or bypass header. The runner can pass exactly one today; the flag itself accepts many. Warning: Competes with the global custom header setting in the same way as userAgent, and carries the same plaintext-at-rest caveat when the value is a credential. |
| Proxy (`-p`) | Not passed. | string | Format http://127.0.0.1:8080. Routes the crawl through Burp or Caido, and is already exposed in the URL workflow's config, so it reuses the same field name and placeholder. Warning: The address resolves INSIDE the gospider container, so a loopback value means the container rather than your host. The measured shape of that mistake elsewhere in this workflow is a clean-looking zero, and there is no save-time loopback refusal for this tool yet. |
| Crawl any host containing the seed hostname (`--subs`) | Not passed. crawler.go:230-234 builds the scope filter as `(?:https\|http)://` plus site.Hostname(). | On or off | Widens the crawl filter to just site.Hostname(), so the crawler follows into hosts that sit under the seed hostname instead of stopping at it. Verified accepted by the installed build. It has no counterpart in the URL workflow's vocabulary. Warning: TWO CAVEATS THE UI MUST NOT HIDE. First, it does NOT do what its name suggests for sibling subdomains: the runner seeds gospider with a live host such as https://www.example.com, so the regex becomes www.example.com, which still does not match api.example.com. Sibling discovery comes from a different mechanism entirely (crawler.go:547 GetSubdomains against the eTLD+1) and runs regardless of this flag. Second, the regex is UNANCHORED and matched against the whole URL, so a third-party URL that merely contains the hostname in a query parameter passes the scope filter. Describe it as widening the crawl filter, never as finding subdomains. |
| Global rate limit (Settings, Rate limits) | `5` | 1 to 20 | Concurrent crawling threads. |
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
