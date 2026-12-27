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
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Providers | `wayback, commoncrawl, otx, urlscan` | list | Archive providers to query; empty uses all four. |
| Include subdomains of each host (--subs) | `Off` | On or off | Queries archives across subdomains. |
| Threads | `5` | 1 to 50 | Concurrent provider queries. |
| HTTP timeout (seconds) | `45` | 1 to 600 | Per-request timeout to archive APIs. |
| Retries | `2` | 0 to 10 | Retry attempts on transient errors. |
| Timeout per host (minutes) | `10` | 1 to 60 | Maximum runtime per host. |
| Skip extensions | `Empty` | list | Comma-separated extensions to skip, e.g. png, jpg, woff2. |
| Extensions to skip (`--blacklist`) | Unset. Every archived URL is returned, images, CSS and JS included. | list | In this workflow gau's output is mined for hostnames, so static-asset URLs are noise that inflates the result set toward the runner's 1000-line reduction threshold at subdomainScrapingUtils.go:871. Trimming them keeps more distinct hosts under that cap. Warning: SPELLING TRAP, VERIFIED. The values MUST be dot-prefixed. `--blacklist png,jpg,css,js` is a complete no-op: the baseline was 177 URLs of which 69 matched those extensions, and all 69 survived. The `--blacklist=png,...` equals form and the repeated `--blacklist png --blacklist js` form are also no-ops. Only `--blacklist .png,.js` worked (177 down to 137, exactly the 40 matching URLs removed). --help's wording, 'list of extensions to skip', invites the broken form, so the UI must prepend the dot itself. |
| Drop these MIME types (`--ft`) | Unset. No MIME filtering. | list | Same noise reduction as the extension blacklist but keyed off what the archive actually recorded rather than the URL suffix, so it also catches extensionless static assets. Warning: Multi-value is safe, verified: `--ft text/css,image/png` returned 151 of 177 reproducibly across three runs, matching the 2 and 24 removed individually. A MIME type that never occurs is a harmless no-op. One run did return 0 during a rapid back-to-back batch and then 151 on every re-run, which is the non-determinism described in the tool notes rather than anything about this flag. |
| Drop these status codes (`--fc`) | Unset. Every archived response code is returned. | list | Archive snapshots include large volumes of 404s and redirects, which represent hosts that never served content. Warning: Multi-value is safe HERE, verified: `--fc 404,302` returned 142 of 177 reproducibly across two runs. Do not assume the same of matchStatusCode below, where multi-value is broken. The two families of filter behave differently and the asymmetry is undocumented. |
| Fetch URLs from (YYYYMM) (`--from`) | Unset. No lower bound, so the entire archive history is returned. | string | Recent-only results bias toward hosts that still exist, which is what subdomain enumeration wants: a host archived once in 2011 is usually dead. Verified working: `--from 202401` reduced one target from 177 to 153. Warning: A malformed value is SILENTLY IGNORED rather than rejected. `--from 2024-01` exited 0 and returned the full 177, so the operator believes a filter applied when none did. The YYYYMM shape has to be validated in the UI. |
| Keep only this MIME type (`--mt`) | Unset. No MIME filtering. | string | `--mt text/html` narrows the result set to pages rather than assets when the goal is hostnames from real content. Warning: VERIFIED SILENT-NOTHING, SINGLE VALUE ONLY. `--mt text/html` returned 83 of 177 stably, text/css 5 and image/png 31, but `--mt text/css,image/png` returned ZERO across three runs and the repeated-flag form `--mt a --mt b` also returned zero. BOTH multi-value syntaxes are broken. Same rule as matchStatusCode: single-select only, and the UI must enforce it. |
| Keep only this status code (`--mc`) | Unset. Every archived response code is returned. | string | Restricting to 200 keeps only URLs the archive saw serve real content, which is a strong signal the host was live. Warning: VERIFIED SILENT-NOTHING, TWO WAYS, AND SINGLE VALUE ONLY. `--mc 200` returned 125 of 177 correctly, but `--mc 200,301,302` returned ZERO lines with exit 0, reproducibly across two runs: the match filters are broken on multi-value in 2.2.4 while the drop filters are not. A code that never occurs also yields zero (`--mc 999`, exit 0, no stderr). This must be rendered as a SINGLE-SELECT, never a multi-select. The vocabulary cannot enforce that today, because a string value is only type-checked, so the UI carries that responsibility until a pattern constraint exists. |
| HTTP proxy URL (`--proxy`) | Unset. Requests go direct from the ephemeral container. | string | Routes archive traffic through Burp or Caido for inspection, or through an egress proxy for source-IP control. Warning: VERIFIED SILENT-NOTHING. `--proxy http://127.0.0.1:9999` with nothing listening exited 0, produced ZERO URLs and wrote NOTHING to stderr beyond the config warning. A stale proxy turns every gau scan into a silent no-op recorded as success. Note also that the container is `docker run --rm` with default networking, so 127.0.0.1 means the GAU CONTAINER, not your host: the operator's most obvious value is the broken one. Unlike subfinder's proxy, this one is not yet refused at save time (wildcardScopeProblems only covers subfinder), so the check has to be added there before this is wired. |
| Fetch URLs to (YYYYMM) (`--to`) | Unset. No upper bound. | string | Completes the date window, which is useful for diffing what the archive knew at two points in time. Warning: VERIFIED SILENT-NOTHING. `--to 202001` on a domain first archived after 2020 returned ZERO lines with exit 0 and no stderr. A window that excludes the target's entire archive history is indistinguishable from a clean scan. The UI must reject fromDate later than toDate, and should warn on any upper bound more than a year old. |
| Global rate limit (Settings, Rate limits) | `10` | 1 to 50 | Requests to web archive sources. |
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
