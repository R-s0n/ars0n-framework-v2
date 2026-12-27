---
title: Katana
type: tool
summary: URLs, endpoints and linked assets crawled from the target's sites.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Company: Cloud assets (brute force and crawl)](../workflows/company/cloud-assets-brute-force.md); [URL: Live target crawling](../workflows/url/live-crawling.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | cloud assets, endpoints |
| Container | `ars0n-framework-v2-katana-1` |
| Upstream | https://github.com/projectdiscovery/katana |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Company: Cloud assets (brute force and crawl)](../workflows/company/cloud-assets-brute-force.md).
2. On the **Katana** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Timeout per host (minutes) | `20` | 1 to 240 | Applies to each host separately. |
| Rate limit (req/s) | `0` | 0 to 500 | Zero uses the rate of the target, then the one from Settings. |
| Concurrency (-c) | `10` | 1 to 100 | Requests at the same time. |
| Parallelism (-p) | `15` | 1 to 100 | Concurrent target URLs processed. |
| Depth | `5` | 1 to 20 | How many links deep the crawl goes. |
| Timeout (s) | `10` | 1 to 120 | Per-request timeout in seconds. |
| Retries | `1` | 0 to 10 | Retry attempts for failed requests. |
| Max duration (s) | `0` | 0 to 7200 | Stops the whole crawl. Zero means no limit. |
| Max response size | `4194304` | 0 to 50000000 | Maximum response body size in bytes. |
| Known files | `all` | text | all, robotstxt, or sitemapxml. |
| Field scope | `rdn` | text | dn, rdn, fqdn, or a regex. |
| Extension filter | `Empty` | text | Comma separated, e.g. png,css,woff. |
| Parse JavaScript (-jc) | `On` | On or off | Reads scripts for more endpoints. |
| jsluice parsing (memory intensive) | `Off` | On or off | Finds more in scripts, but uses more memory. |
| Ignore duplicate query params | `Off` | On or off | Skips duplicate URLs differing only by query values. |
| Automatic form fill | `Off` | On or off | Automatically fills and submits forms while crawling. |
| Headless crawling | `Off` | On or off | Uses headless browser rendering for JavaScript apps. |
| Extract XHR requests | `Off` | On or off | Captures XHR/fetch URLs in headless mode. |
| Pause between requests (`-rd`) | 1 second. | 0 to 60 seconds | Set it to 0 to let the rate limit decide the speed. Warning: With a pause of 1 second the crawl sends about one request per second, even when the rate limit is higher. |
| Do not follow redirects (`-dr`) | Off. Redirects are followed. | On or off | Turn it on to stay on the domain you selected when many of them redirect elsewhere. |
| Keep pages with the same content (`-duf`) | Off. A page with the same content as an earlier one is left out. | On or off | Turn it on to see every address, even when the pages are the same. Warning: Can make the results much longer. |
| List links to other sites (`-do`) | Off. | On or off | Links to storage buckets, CDNs and other services are outside the crawl, but they are often what this step looks for. The crawl lists them and does not visit them. |
| Wait after a page has loaded (`-dwt`) | 5 seconds. | 0 to 120 seconds | Raise it for sites that build their pages slowly. Only used with the headless browser and the domcontentloaded setting. |
| Hosts to leave out (`-e`) | Nothing is left out. | cdn, private-ips | private-ips skips internal addresses that a public name can point to. cdn skips hosts that belong to a CDN. |
| Skip similar addresses (`-fsu`) | Off. | On or off | Treats pages such as /users/123 and /users/456 as the same. Useful on sites with very many pages of one kind. Warning: Skipped pages are not read. |
| Similar addresses before skipping starts (`-fst`) | 10. | 2 to 1000 | Lower it to skip sooner. Only used while similar addresses are skipped. |
| Custom headers (`-H`) | None. | list | Sent with every request, one per line, such as "Authorization: Bearer token". Use it to crawl as a signed in user or to add the header a program asks for. Warning: Every selected domain receives these headers, also one that belongs to somebody else. They are stored with this target's settings and visible to anyone who can open them. |
| Browser start options (`-ho`) | None. | list | Extra options for Chromium, such as --disable-dev-shm-usage. Only used while the headless browser is on. |
| Rate limit for each host (`-hrl`) | No separate limit. | 1 to 1000 requests/sec | Protects a single server when many names of the company point to it. |
| Rate limit for each host per minute (`-hrlm`) | No separate limit. | 1 to 60000 requests/min | Use it when a site counts requests per minute. |
| Crawl with and without a browser (`-hh`) | Off. | On or off | Reads each page both ways, which finds more on sites that use JavaScript only in part. Only used while the headless browser is on. Warning: Sends about twice as many requests. |
| Most pages for each domain (`-mdp`) | No limit. | 1 to 100000 | Stops a very large site from using up the whole time. Warning: Pages beyond this number are not read. |
| Failed browser actions before stopping (`-mfc`) | 10. | 1 to 1000 | The crawl ends after this many failures in a row. Only used while the headless browser is on. |
| Keep all file types (`-ndef`) | Off. Katana leaves out common files such as images and fonts. | On or off | Turn it on to see every file, which can double what the crawl finds. Warning: Uses more memory. Use it together with leaving out the raw answers. |
| Keep the browser profile between pages (`-noi`) | Off. Every page starts with a clean profile. | On or off | Turn it on when a site only works with cookies from an earlier page. Only used while the headless browser is on. |
| Start the browser without a sandbox (`-nos`) | Off. | On or off | Turn it on if the browser does not start inside the container. Only used while the headless browser is on. Warning: The browser is then less protected against harmful pages. |
| Leave out the raw answers (`-or`) | Off. | On or off | Uses about half the memory. The results are the same. |
| When a page counts as loaded (`-pls`) | heuristic. | heuristic, load, domcontentloaded, networkidle, none | networkidle waits until the page has stopped loading data and finds the most. none does not wait at all. Only used while the headless browser is on. |
| Try parent folders (`-pc`) | Off. | On or off | For /a/b/c.js it also requests /a/b/ and /a/, where a file listing may be open. Warning: Sends several times as many requests. |
| Proxy (`-proxy`) | No proxy. | string | Sends the crawl through an HTTP or SOCKS5 proxy, such as one that records the traffic. Warning: The address is used inside the container, where 127.0.0.1 is the container itself. If the proxy does not answer, the scan finds nothing. |
| Rate limit per minute (`-rlm`) | No separate limit. | 1 to 60000 requests/min | Use it when a site counts requests per minute. |
| DNS resolvers (`-r`) | The DNS of the container. | list | Set your own servers when names resolve differently inside the company's network. Warning: If these servers do not answer, the scan finds nothing and still finishes. File names and 127.0.0.1 are refused. |
| Crawl order (`-s`) | depth-first. | depth-first, breadth-first | breadth-first covers many parts of a large site quickly. depth-first follows one branch to its end first. |
| Browser (`-scp`) | The browser that Katana picks. | /usr/bin/chromium, /usr/bin/chromium-browser | Both choices start the Chromium that comes with the container. Choose one if the headless browser does not start. Only used while the headless browser is on. |
| Wait until a page is stable (`-time-stable`) | 1 second. | 0 to 60 seconds | Raise it for pages that keep loading content. It only matters with the headless browser. |
| Change the TLS fingerprint (`-tlsi`) | Off. | On or off | Some firewalls recognize a crawler by the way it starts a connection. Try it when a site returns almost nothing. |
| Global rate limit (Settings, Rate limits) | `150` | 1 to 500 | Requests per second. On a company target it is 10 until you move this slider. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Katana** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> Katana sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `GET` | `/api/katana-company-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/katana-company-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/katana-company/run/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/katana-company/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/katana-company/target/{scope_target_id}/cloud-assets` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/katana-url-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/katana-url-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/katana-url/run` | Target editor, owner, or admin (api:write) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
