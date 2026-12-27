---
title: CeWL
type: tool
summary: Subdomains guessed from words on the target's own pages.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Wildcard: Brute force](../workflows/wildcard/brute-force.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | subdomains |
| Container | `ars0n-framework-v2-cewl-1` |
| Upstream | https://github.com/digininja/CeWL |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Wildcard: Brute force](../workflows/wildcard/brute-force.md).
2. On the **CeWL** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Only follow paths that match (`--allowed`) | Every link on the same host is followed. | string | A regular expression, such as ^/(about\|docs), that keeps the crawl on part of a large site. Warning: If no path matches, no words are collected and nothing is brute forced. |
| Password (`--auth_pass`) | None. | string | Used together with the login type and the user name. Warning: Stored with this target's settings and visible to anyone who can open them. |
| Login type (`--auth_type`) | No login. | basic, digest | Lets CeWL read pages behind an HTTP login. Set the user name and password too. Warning: For sites that use a cookie or token, add a header instead. |
| User name (`--auth_user`) | None. | string | Used together with the login type and the password. |
| Add the domain name (`--capture-domain`) | Off. | On or off | Adds the site's own domain name as a word. The effect is small. |
| Add words from paths (`--capture-paths`) | Off. | On or off | Adds the parts of each URL path as words. Names such as portal or careers are often subdomains too. |
| Add words from host names (`--capture-subdomains`) | Off. | On or off | Adds every part of the host names the crawl sees. These are real names of the target, so they are good guesses. Warning: Lower the minimum word length to 3 as well, or short names such as api and dev are still dropped. |
| Add words from the whole URL (`--capture-url-structure`) | Off. | On or off | Turns on the options for domain names, host names and paths together. |
| Write out umlauts (`--convert-umlauts`) | Off. | On or off | Turns letters such as ü into ue. Use it on German or Nordic sites, where these words would otherwise lose letters. |
| Crawl depth (`-d`) | 2. | 0 to 5 | How many links deep to go. 1 reads the front page and the pages it links to. Higher values collect more words and take longer. Warning: With 3 or more, a large site often reaches the 10 minute limit, and only part of its words are used. |
| Paths to skip | No path is skipped. | list | Leaves out exactly these paths, one per entry, such as /logout. |
| Extra headers (`-H`) | None. | list | Sends these headers with every request, written as Name: value. Use a Cookie or Authorization header to read pages behind a login. Warning: Stored with this target's settings and visible to anyone who can open them. |
| Read stylesheets (`--keep-css`) | Off. | On or off | Also takes words from CSS. It rarely adds anything useful. |
| Read JavaScript (`--keep-js`) | Off. | On or off | Also takes words from scripts. Turn it on for apps that build their pages in the browser. Warning: Adds many meaningless words. Set a maximum word length as well. |
| Lowercase words (`--lowercase`) | Off. The framework lowercases the finished wordlist itself. | On or off | Makes CeWL count API and api as one word. The wordlist stays the same. |
| Maximum word length (`-x`) | 20. Longer words are always dropped. | 3 to 20 | Lower it to keep the wordlist short. |
| Read document properties (`-a`) | Off. | On or off | Also reads author and company names from documents such as PDF files. The scan takes longer. |
| Minimum word length (`-m`) | 5. | 3 to 20 | Lower it to 3 to keep short names such as api, dev and cdn, which are common subdomains. Warning: A high value leaves few or no words to try. |
| Follow links to other sites (`-o`) | Off. Only pages on the same host are read. | On or off | Also reads pages on other sites that the target links to, such as a help center. Warning: Sends requests to sites that may be out of scope. |
| Proxy host (`--proxy_host`) | No proxy. | string | Sends the crawl through this proxy, such as Burp or Caido. Warning: The address is used inside the container, where 127.0.0.1 is the container itself. If the proxy does not answer, no words are collected. |
| Proxy port (`--proxy_port`) | 8080 when a proxy host is set. | 1 to 65535 | The port of the proxy above. |
| Keep words with numbers (`--with-numbers`) | On. | On or off | Keeps words such as web01 and api2. Turn it off for a wordlist of plain words. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **CeWL** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> CeWL sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/cewl-urls/run` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/cewl-wordlist/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/cewl-wordlist/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/cewl/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/cewl/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/cewl` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
