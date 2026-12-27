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
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Only follow paths matching this regex (`--allowed`) | Unset. Every same-host link is followed. | string | The way to keep CeWL out of a 10,000-page product catalogue while still crawling /about, /careers and /docs. Warning: VERIFIED SILENT-NOTHING. `cewl.rb https://example.com -d 1 --allowed '/foo'` printed the banner, emitted ZERO words and exited 0. A pattern that matches nothing produces an empty wordlist, an empty shuffledns brute force and two clean exits. cewl.rb:697 compiles the value with Regexp.new, so a malformed regex is additionally a hard Ruby error. Compile it at save time, and refuse to record a CeWL run that produced zero words as a success. |
| Auth password (`--auth_pass`) | Unset. | string | Paired with authType and authUser: all three or none. Warning: A CREDENTIAL. Stored as it is sent, in the wildcard_tool_settings jsonb column, and echoed back on every read of this tool's settings. It belongs in the framework's API-key store rather than here, and until it is there this field should be treated as plaintext at rest. |
| HTTP auth type (`--auth_type`) | Unset, no authentication. | basic, digest | CeWL behind a login reads the application's real vocabulary instead of the marketing shell. Only these two values exist in CeWL 6.3.1. Warning: All three of authType, authUser and authPass are required together or none. There is no cookie or bearer option in 6.3.1, so anything token-based has to go through headers instead. |
| Auth username (`--auth_user`) | Unset. | string | Paired with authType and authPass: all three or none. |
| Add the main domain to wordlist (`--capture-domain`) | Off. | On or off | Lowest value of the three for subdomain brute forcing, since the domain itself is already known, but it is what makes company-name permutations appear. |
| Add URL path components to wordlist (`--capture-paths`) | Off. | On or off | cewl.rb:1045-1054. Path segments are frequently reused as hostnames (/admin, /portal, /careers), so this is cheap coverage. |
| Add subdomain components to wordlist (`--capture-subdomains`) | Off. | On or off | THE HIGHEST-VALUE FLAG ON THIS TOOL FOR THIS WORKFLOW, and it did not exist in older CeWL. cewl.rb:1058-1068 splits the hostname of every crawled URL and adds each label as a word, so real observed subdomain labels feed straight into the shuffledns brute force instead of having to appear as prose. Warning: It is gated on min_word_length, so leaving minWordLength at the runner's 5 silently discards api, dev and cdn all over again. The two settings have to be changed together. |
| Capture all URL structure (`--capture-url-structure`) | Off. | On or off | Shorthand: cewl.rb:657-661 sets capture_paths, capture_subdomains and capture_domain together. Warning: If this is exposed alongside the three individual switches, the UI must make them follow it, or an operator will see this on and the three off and have no way to know which won. |
| Convert Latin-1 umlauts (ae, oe, ue, ss) (`--convert-umlauts`) | Off. | On or off | The Go post-filter deletes every character outside [a-z0-9], so on a German or Nordic target 'ueber' currently arrives as 'ber'. With this on it arrives as 'ueber', which is what the real hostname would be. Genuinely changes results on non-English targets and does nothing on English ones. |
| Spider depth (`-d`) | The runner hardcodes -d 2, which is also CeWL's own default. | 0 to 5 | CeWL's only cost dial. Depth 2 on a large marketing site is already hundreds of pages with no concurrency and no delay control; depth 1 is the landing page alone. Warning: Depth 3 and above is where the runner's `timeout 600` wrapper starts truncating the crawl mid-run and leaving a partial wordlist. The runner CONTINUES past that failure, so the host simply contributes fewer words and the scan reports success. |
| Paths to exclude | Unset. The flag is --exclude and it is listed under owned flags because its ARGUMENT is a file the runner must write; the list of paths itself is yours. | list | The inverse of allowedPattern and much safer, because it removes known-useless areas (logout links, print views, pagination) without risking an empty result. Warning: NOT COMPOSABLE AS A FLAG YET, which is why this option carries none and BuildWildcardArgs emits nothing for it. cewl.rb:682-693 reads --exclude from a FILE of paths, one per line, so wiring this means the runner writing the list into the cewl container and passing that path. Storing it as a list here is deliberate: storing a path instead would be a path only the framework could ever produce. |
| Extra headers (`-H`) | None beyond the User-Agent. | list | Format is name:value and the flag repeats (cewl.rb:501). This is the ONLY way to give CeWL a session cookie or an Authorization header, because CeWL 6.3.1 has no --cookie flag at all. Warning: Same plaintext-at-rest caveat as authPass whenever the value carries a session cookie or a token. |
| Keep CSS (`--keep-css`) | Off. CSS is stripped. | On or off | Much lower value than keepJs. Class names occasionally leak internal project names. Included for completeness, default off. |
| Keep JavaScript (`--keep-js`) | Off. CeWL strips all <script> content with Nokogiri before word extraction. | On or off | On a single-page app, stripping JavaScript means CeWL reads an empty shell. Turning this on is the difference between a 40-word list and a useful one. Verified accepted. Warning: It also floods the list with minified identifiers, which is why it is off by default. Pair it with maxWordLength. |
| Lowercase all parsed words (`--lowercase`) | Off in CeWL. The framework lowercases everything itself in Go afterwards. | On or off | Mostly redundant given the Go post-filter, but it changes CeWL's own deduplication: without it, 'API' and 'api' are two entries with their counts split, which matters if the operator ever uses the -c counts to pick a cutoff. |
| Maximum word length (`-x`) | Unset. CeWL emits words of any length and the Go post-filter then drops anything over 20 characters. | 3 to 20 | Caps the wordlist size cheaply. Verified accepted: -x 12 produced only words of 12 characters or fewer. Warning: Any value below 3 makes the Go post-filter discard everything CeWL produced, the same silent-clean shape as minWordLength. Clamped to 3..20 for that reason. |
| Include document metadata (`-a`) | Off. | On or off | Runs exiftool over downloadable documents and harvests author, producer and company fields, which is where real internal names come out. Warning: Slower, and it needs a writable temp dir (--meta-temp-dir, default /tmp) which stays runner owned. Read from the GetoptLong table rather than run, so the cost was not measured. |
| Minimum word length (`-m`) | The runner hardcodes -m 5. CeWL's own default is 3. | 3 to 20 | ARGUABLY THE MOST VALUABLE SINGLE CHANGE AN OPERATOR CAN MAKE TO THIS TOOL. Subdomain labels are short: api, dev, uat, cdn, ws. The shipped -m 5 throws every one of those away before shuffledns ever sees them. Warning: VERIFIED SILENT-NOTHING. `cewl.rb https://example.com -d 1 -m 40` prints the banner, emits ZERO words and EXITS 0. The runner then writes an empty combined wordlist, copies it into the shuffledns container, and shuffledns brute-forces nothing and also exits 0: two clean exits, no error anywhere, and a scan recorded exactly like a real brute force that found nothing. The Go post-filter separately keeps only words of length 3 to 20, so any value above 20 guarantees an empty wordlist whatever the page contains. That is why the range is clamped to 3..20. |
| Let the spider visit other sites (`-o`) | Off. cewl.rb:930-939 requires host, port AND scheme to match before following a link. | On or off | Occasionally you want the words from a docs subdomain or a CDN-hosted help centre that the main site links to. Warning: SCOPE ESCAPE. With this on, CeWL follows links to any third party the target references and pulls their vocabulary into a wordlist that is then brute-forced against your target: wasted DNS, and on a bug bounty engagement traffic to hosts that are not in scope. Note also that because host, port and scheme must ALL match when it is off, an http to https redirect on the same host is treated as offsite. That is CeWL behaviour, not a framework bug. Read from source, not run. |
| Proxy host (`--proxy_host`) | Unset, direct connection. | string | Routes the crawl through Burp or Caido so the operator can see what CeWL actually fetched. The framework already has Burp and Caido integration, so this is a real lever rather than a curiosity. Warning: The value resolves INSIDE the cewl container, so 127.0.0.1 means the container and not your host, and the measured shape of that mistake elsewhere in this workflow is zero results with exit 0. There is no save-time loopback refusal for this tool yet. |
| Proxy port (`--proxy_port`) | 8080 when proxyHost is set. | 1 to 65535 | Paired with proxyHost. CeWL also has --proxy_username and --proxy_password if the proxy is authenticated; they are not exposed here because no authenticated proxy was tested. |
| Accept words containing numbers (`--with-numbers`) | On. The runner passes --with-numbers; CeWL's own default is letters only. | On or off | Numbered hosts are everywhere (web01, api2, ns3), so turning this off halves the useful yield for subdomain brute forcing. It is exposed only so an operator generating a PASSWORD wordlist rather than a subdomain wordlist can turn it off. |
| Global rate limit (Settings, Rate limits) | `10` | 1 to 50 | Requests when crawling pages for wordlists. |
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
