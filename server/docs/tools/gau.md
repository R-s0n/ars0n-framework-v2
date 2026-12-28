---
title: GAU
type: tool
summary: URLs and subdomains from four public web archives.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Wildcard: Subdomain scraping](../workflows/wildcard/subdomain-scraping.md); [URL: Archive and JavaScript mining](../workflows/url/archive-js-mining.md) |
| Touches the target | Queries public or third-party sources (does not probe target directly) |
| Needs | No API key required |
| Gives you | subdomains, endpoints |
| Container | `ars0n-framework-v2-gau-1` |
| Upstream | https://github.com/lc/gau |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Wildcard: Subdomain scraping](../workflows/wildcard/subdomain-scraping.md).
2. On the **GAU** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Providers | `wayback, commoncrawl, otx, urlscan` | list | Archive providers to query; empty uses all four. |
| Include subdomains of each host (--subs) | `Off` | On or off | Queries archives across subdomains. Hosts that are not in scope yet are listed for you to allow, and no tool requests them. |
| Threads | `5` | 1 to 50 | Concurrent provider queries. |
| HTTP timeout (seconds) | `45` | 1 to 600 | Per-request timeout to archive APIs. |
| Retries | `2` | 0 to 10 | Retry attempts on transient errors. |
| Timeout per host (minutes) | `10` | 1 to 60 | Maximum runtime per host. |
| Skip extensions | `Empty` | list | Comma-separated extensions to skip, e.g. png, jpg, woff2. |
| File types to skip (`--blacklist`) | Every archived URL is returned, including images and stylesheets. | list | Leaves out URLs that end in these extensions, such as png or css. They rarely lead to new hosts. |
| Content types to drop (`--ft`) | Nothing is dropped. | list | Leaves out URLs that the archive stored with these types, such as image/png. It also catches images without a file extension. |
| Status codes to drop (`--fc`) | Nothing is dropped. | list | Leaves out URLs that the archive stored with these codes, such as 404. |
| From month (YYYYMM) (`--from`) | No start date. | string | Only returns URLs archived in or after this month, such as 202401. Recent URLs more often belong to hosts that still exist. Warning: Write the year and month without a dash. Anything else is ignored. |
| Keep only this content type (`--mt`) | Every type is kept. | string | Limits the results to one type, such as text/html. Warning: Takes a single value. With more than one the filter is not applied. |
| Keep only this status code (`--mc`) | Every status code is kept. | string | With 200 you only get URLs that returned a page when they were archived. Warning: Takes a single value. With more than one the filter is not applied. |
| HTTP proxy (`--proxy`) | No proxy. | string | Sends the requests to the archives through this proxy, such as Burp or Caido. Warning: The address is used inside the container, where 127.0.0.1 is the container itself. For a proxy on this computer use its network address, or host.docker.internal with Docker Desktop. If the proxy does not answer, the scan finds nothing. |
| To month (YYYYMM) (`--to`) | No end date. | string | Only returns URLs archived in or before this month. Together with the start month it gives you one period. Warning: If the target was first archived later than this, the scan finds nothing. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **GAU** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> GAU queries external public or keyed sources rather than probing the target directly. Keep API rate limits in mind and only work on targets you are authorized to test.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `GET` | `/api/gau-url-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/gau-url-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/gau-url/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/gau-url/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/gau/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/gau/{scanID}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/gau` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/gau-url` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
