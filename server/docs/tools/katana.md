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
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Timeout per host (minutes) | `20` | 1 to 240 | Applies to each host separately. |
| Rate limit (req/s) | `0` | 0 to 500 | Zero uses Katana default of 150 requests per second. |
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
| Delay between requests (`-rd`) | The runner passes -rd 1, so there is a full second between requests on every company crawl today. katana's own default is 0. | 0 to 60 seconds | This, not the rate limit, is what makes a company crawl slow: -rd 1 with -rl 10 means the delay dominates and the effective rate is about 1/s, not 10/s. Warning: IT SILENTLY DEFEATS rateLimit. An operator who sets rateLimit to 50 and leaves this alone will see no change at all. The two must be shown together and the save endpoint states the effective rate. |
| Do not follow redirects (`-dr`) | Off, so redirects are followed. | On or off | A company domain list is full of parked and redirecting names. Following them means one crawl silently becomes a crawl of somewhere else; not following them means the redirect target is recorded as an asset in its own right. Warning: Either choice changes what the scan claims to have covered, and neither is marked on the scan row. |
| Disable duplicate-content filtering (`-duf`) | Off, so katana deduplicates identical response content. | On or off | Two URLs with identical bodies are deduplicated by default. That is usually right, but the URL itself may be the cloud asset - two identical pages served from two different storage origins - and the deduplicated one never reaches the parser. Warning: Turning it on will substantially increase output volume on a templated site, and the runner buffers all of it. |
| Report out-of-scope endpoints (`-do`) | Off. External endpoints found while crawling are followed nowhere and are not printed. | On or off | FOR THIS SCAN THE OFF-SITE LINKS ARE THE PRIZE. A link to a bucket, a CDN origin or a third-party SaaS tenant is out of scope for crawling but is exactly the cloud asset the parser is looking for. Turning it on adds those URLs as their own output lines instead of relying on the body regex catching them. Measured: 10928 lines without it and 10932 with, so it adds lines and removes none. Warning: It widens what gets STORED as a company asset, not what gets crawled, so it pairs with a review step rather than replacing one. |
| DOM wait time (`-dwt`) | Not sent; katana's default is 5. | 0 to 120 seconds | Heavy SPAs need more than 5s before the asset URLs exist in the DOM. Warning: The help says it applies 'when using domcontentloaded strategy', so it is ALSO inert under any other pageLoadStrategy. The headless gate catches the common case; the strategy dependency is not expressible as a switch and has to be read here. |
| Exclude hosts matching (`-e`) | Not sent, so nothing is excluded: the crawl will happily follow a link into an RFC1918 address that a company DNS record resolves to. | cdn, private-ips | 'private-ips' is a genuine scope guard for a company estate whose DNS routinely contains internal-only records. 'cdn' stops the crawl burning its budget on a CDN's own asset host. Warning: MEASURED SILENT SCAN-KILLER IF LEFT FREE-TEXT. The help says the value may be cdn, private-ips, a cidr, an ip OR A REGEX, and an unrecognised string is taken as a regex: `-e ".*"` printed NOTHING and exited 0, every host excluded, clean success, zero assets. Restricting this to the two named presets is what makes that kill unreachable, so do NOT widen it to free text. |
| Filter similar-looking URLs (`-fsu`) | Off. | On or off | Collapses /users/123 and /users/456. Same intent as ignoreQueryParams but for path segments. Warning: Same trade as ignoreQueryParams: a collapsed URL is a body the parser never reads. |
| Similar-URL threshold (`-fst`) | Not sent; katana's default is 10 distinct values before a path position is treated as a parameter. | 2 to 1000 | Tunes filterSimilar. Warning: Inert without filterSimilar, so the UI greys it out rather than accepting a value that does nothing. |
| Extract forms and inputs into the JSONL (`-fx`) | Off. | On or off | Adds form, input, textarea and select elements to the jsonl output. Warning: ParseKatanaResults reads only request.method, request.endpoint, request.source, response.status_code, response.headers and response.body, so any field this adds is IGNORED today. It is a control that changes the output and changes no stored result until the parser is extended. |
| Custom headers and cookies (`-H`) | Not sent. The company crawl is entirely unauthenticated and carries no identifying header. Format is 'Name: value'. | list | Same concept and key as the URL workflow's headers. This is how a programme-required identifying header gets onto every request of an estate-wide crawl, and how an authenticated crawl of a company portal happens at all. Warning: A CREDENTIAL PUT HERE IS SENT TO EVERY SELECTED ROOT DOMAIN, INCLUDING ANY THIRD-PARTY DOMAIN IN THE LIST. Unlike the URL workflow there is no per-host scoping in the company runner and no host check anywhere, so never auto-populate this from the Session Manager. |
| Extra Chrome launch options (`-ho`) | Not sent. | list | Where --disable-dev-shm-usage and proxy-server arguments go for a containerised Chrome. Same key spelling as the Wildcard nuclei vocabulary's headlessOptions. Warning: On the sibling nuclei image the equivalent flag is FATAL without headless. The whole group is gated behind the headless switch and these keys are never emitted when it is off. |
| Per-host rate limit (`-hrl`) | Not sent, so the global -rl is the only cap and a single host can absorb all of it. | 1 to 1000 requests/sec/host | A company crawl fans out across subdomains that frequently share one origin. A global limit of 10/s can still be 10/s against one poor box. Warning: PARSE-VERIFIED ONLY: accepted, crawl completed, exit 0. Per-host pacing was not observed. |
| Per-host rate limit per minute (`-hrlm`) | Not sent. | 1 to 60000 requests/min/host | The per-minute form of hostRateLimit, for targets that count over a window. Warning: PARSE-VERIFIED ONLY: accepted, crawl completed, exit 0. |
| Hybrid headless crawling (`-hh`) | Off. | On or off | Runs the standard and headless crawlers together, so a site that is half server-rendered and half SPA gets both. Warning: Inert without headless, and it roughly doubles the request volume per page. |
| Max pages per domain (`-mdp`) | Not sent, so unlimited (help: 'default unlimited'). | 1 to 100000 | The company scan loops over every selected root domain with no wall-clock or page bound of any kind, so one enormous domain can consume the whole run. This is the cheapest cap available and it is new in v1.7.0. Measured: `-mdp 1` returned exactly 1 line where the same target uncapped returned 10928. Warning: A low cap silently truncates the crawl and the stored scan record says 'success' either way, so if it is set it has to be visible in the results. |
| Max consecutive action failures (`-mfc`) | Not sent; katana's default is 10. | 1 to 1000 | Stops a headless crawl grinding on a page whose actions all fail. Warning: Same shape as nuclei's -mhe: once the count is hit the crawl STOPS and katana still exits 0, so a truncated crawl is stored identically to a complete one. |
| Disable katana's built-in extension filter (`-ndef`) | Off, so katana's built-in default extension filter is active and is silently removing output today. | On or off | THE HIGHEST-VALUE SINGLE SWITCH IN THIS VOCABULARY for cloud-asset discovery. Measured on the same target at the same depth with identical flags otherwise: 10928 output lines by default against 22878 with -ndef. The default filter is currently hiding just over half of what katana found. Warning: It roughly doubles output volume and the runner buffers all of it in memory in the API process. Pair it with omitRaw. |
| Do not use incognito mode (`-noi`) | Off, so each crawl starts with a clean profile. | On or off | Needed when the crawl has to reuse a browser profile that already holds a session. Warning: It makes state leak between domains in the same company run, which for a multi-domain crawl is the wrong default and is why it is off. |
| Start Chrome with --no-sandbox (`-nos`) | Off. | On or off | Chrome's sandbox usually cannot start as root inside a container, so this is the standard fix and is almost always required for headless to work at all in Docker. Warning: It removes a browser sandbox on a process that renders untrusted pages. Acceptable inside a throwaway container, not a decision to make casually. |
| Omit raw request/response from the JSONL (`-or`) | Off, so every JSONL line carries request.raw AND response.raw in full, roughly doubling the bytes the runner buffers. | On or off | VERIFIED SAFE FOR THE PARSER. ParseKatanaResults never reads request.raw or response.raw - its struct has only method, endpoint, source, status_code, headers and body - and inspection of the JSONL the exact runner flags produce confirmed response.raw carries the full body a second time, verbatim, alongside response.body. Warning: TWO HALVES MEASURED, ONE NOT: the duplication and the parser's blindness to raw were both observed, but -or itself was not run, so the size saving is inferred rather than seen. |
| Page load strategy (`-pls`) | Not sent; katana's default is 'heuristic'. | heuristic, load, domcontentloaded, networkidle, none | networkidle waits for the XHRs that fetch the storage URLs; 'none' returns before anything has rendered. Warning: 'none' with headless on is a crawl of empty shells that still exits 0. The five documented values are a fixed select for that reason: the enum is what makes a typo unreachable. |
| Auto-crawl parent paths (`-pc`) | Off. | On or off | Given /a/b/c.js it also requests /a/b/ and /a/. Directory listings and stray index pages are a common place for an S3 or storage URL to be sitting in plain text. Warning: Multiplies request count by roughly the average path depth of the site. |
| HTTP or SOCKS5 proxy (`-proxy`) | Not sent. | string | Same key spelling as the URL workflow's proxy. Routes the crawl through Caido or Burp so the estate walk sits in the same history as the manual testing. Warning: 127.0.0.1 means THE KATANA CONTAINER, not the operator's host, and this project has already measured that exact mistake silently emptying a subfinder scan. Loopback is refused on save; use the host's LAN address or host.docker.internal. |
| Rate limit per minute (`-rlm`) | Not sent. Pacing is per second via -rl only. | 1 to 60000 requests/min | A target that measures a rolling minute rather than an instantaneous rate is paced correctly by this and not by -rl. Warning: PARSE-VERIFIED ONLY: `-rlm 60` was accepted and the crawl completed, but the pacing was not timed. Setting both -rl and -rlm was not measured for precedence, so treat them as mutually exclusive rather than guessing which wins. |
| Custom DNS resolvers (`-r`) | Not sent, so the katana container's own resolver (Docker's DNS) is used. | list | A company estate with split-horizon DNS resolves differently from inside and outside. Without this the crawl sees whatever the Docker network sees. Warning: The help says '(file or comma separated)' and ONLY THE COMMA-SEPARATED FORM CAN WORK HERE: the file form is a path inside the katana container and the runner copies nothing in, so a host path silently resolves to nothing. A loopback resolver inside the container answers nothing at all, and this project has measured that exact failure producing 0 results with exit 0. Both a path and a loopback address are refused on save. |
| Visit strategy (`-s`) | Not sent; katana's default is depth-first. | depth-first, breadth-first | breadth-first gets a wide shallow map of a large estate quickly, which is usually what a cloud-asset sweep wants; depth-first burrows into one branch. Warning: MEASURED SILENT SCAN-KILLER IF LEFT FREE-TEXT. An invalid strategy is not rejected: `-s bogus` printed the banner and 'Crawl completed in 0ms. 0 endpoints found.' and EXITED 0, which the company runner stores as a domain scanned with no assets. It MUST stay a fixed select. |
| Browser binary to use for headless (`-scp`) | Not sent, so katana asks rod for its own browser: the pre-seeded link to Debian chromium on the pinned image, or a scan-time download if that browser fails to start. | /usr/bin/chromium, /usr/bin/chromium-browser | THE EXPLICIT BROWSER CHOICE FOR HEADLESS. Both offered paths exist on the pinned v1.8.0 image (each a link to Debian chromium 156), and with -scp katana launches that binary directly instead of rod's managed browser (on the old image this was the only setting measured to stop the download). Measured: -scp /usr/bin/chromium and -scp /usr/bin/chromium-browser both crawled with no download. Warning: Restricted to the two paths that were measured to exist. A free-text path that is wrong sends headless back to downloading a browser, or fails the launch, and neither is announced. |
| Technology detection (`-td`) | Off. | On or off | Fingerprints each crawled host. Warning: Same as formExtraction: the company parser does not read the technology field, so nothing in the framework will show the result. Either wire it into katana_company_cloud_assets or leave it off. |
| Page-stability wait (`-time-stable`) | Not sent; katana's default is 1. | 0 to 60 seconds | How long katana waits for a page to settle before reading it. Heavy JS estates need more. Warning: Its interaction with non-headless crawling was not measured. Treat it as headless-relevant until proven otherwise. |
| Randomise TLS client hello (JA3) (`-tlsi`) | Off. | On or off | Some WAFs fingerprint the Go TLS stack and serve a crawler a different site. This is the cheapest thing to try when a domain returns almost nothing. Warning: katana's help marks it experimental. |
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
