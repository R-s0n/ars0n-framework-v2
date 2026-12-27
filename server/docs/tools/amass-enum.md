---
title: Amass Enum
type: tool
summary: Subdomains, DNS records and cloud domains from DNS enumeration.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Company: Cloud assets (DNS)](../workflows/company/cloud-assets-dns.md); [Wildcard: Active enumeration](../workflows/wildcard/active-enumeration.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | cloud assets, subdomains |
| Upstream | https://github.com/OWASP/Amass |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Company: Cloud assets (DNS)](../workflows/company/cloud-assets-dns.md).
2. On the **Amass Enum** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Active enumeration (`-active`) | Off. Only public sources and DNS are used. | On or off | Tries zone transfers and reads names from TLS certificates on the company's own servers. This often finds cloud names that no public source knows. Warning: Connects directly to the company's servers. Leave it off on a program that allows passive work only. |
| Ports to read certificates from (`-p`) | Ports 80 and 443. | list | Add ports such as 8443 when the company serves TLS elsewhere. Only used while active enumeration is on. |
| Try altered names (`-alts`) | On. | On or off | Tries variations of names it already found, such as dev2 after dev1. Useful when the company follows a naming pattern, otherwise mostly extra DNS queries. |
| Names to leave out (`-bl`) | Nothing is left out. | list | Amass never looks into these names. Use it for hosts that are out of scope or belong to a noisy CDN. Warning: Every subdomain below a name on this list is left out too. A domain you selected for the scan is refused. |
| DNS brute force (`-brute`) | On. | On or off | Tries the names from the built-in wordlist. It finds most on domains that public sources know little about. Warning: This is the slowest part of the scan. Turning it off makes the scan shorter and finds less. |
| DNS queries per second in total (`-dns-qps`) | No total limit. Only the limit per resolver applies. | 0 to 50000 | Caps all DNS traffic of the scan together. Set it when your own connection or the program's rules limit how much you may send. Warning: With a very low value a domain can reach its time limit before it is done. |
| Deepest level to brute force (`-max-depth`) | No limit. | Min 3 | The largest number of name parts to brute force, such as 4 for a.b.example.com. Lower it to keep a large scan short. Warning: Values below 3 are refused, because they can stop brute forcing altogether. |
| Names needed before going one level deeper (`-min-for-recursive`) | 2. Amass brute forces below a name once it has found two names there. | 1 to 10 | Raise it to go deeper in fewer places and finish sooner. Lower it to 1 to go deeper everywhere. |
| Do not brute force deeper levels (`-norecursive`) | Off. Deeper levels are brute forced too. | On or off | Keeps a scan of many domains manageable by checking the first level only. Warning: Names below the first level are then only found through public sources. |
| DNS queries per second for each untrusted resolver (`-rqps`) | The Amass rate limit from Settings, 10 by default. 0 means no limit. | 0 to 10000 | The main speed control. With 18 resolvers, 10 per resolver is about 180 queries per second in total. A value here wins over the one in Settings. |
| Time limit for each domain (`-timeout`) | 25 for each domain. | 1 to 1440 minutes | Raise it for domains with many subdomains. A domain that reaches the limit is reported as incomplete, and what was found is added to its earlier results. |
| DNS queries per second for each trusted resolver (`-trqps`) | The built-in limit of Amass. | 0 to 10000 | Trusted resolvers confirm every name at the end of each domain. Raise it to finish sooner, lower it if they start to refuse queries. |
| Trusted DNS resolvers (`-tr`) | The built-in list of Amass. | list | These servers confirm the names that the untrusted resolvers found. Warning: Names that a trusted resolver cannot confirm are dropped, so use servers you know work. |
| Untrusted DNS resolvers (`-r`) | 18 public resolvers, such as Google, Cloudflare and Quad9. | list | These servers do the bulk of the lookups, so they decide how fast brute forcing goes. Replace them if you run your own. Warning: If they do not answer, brute forcing finds nothing and only names from public sources remain. |
| Active enumeration (`-active`) | On. | On or off | Tries zone transfers and reads names from TLS certificates on the target's own servers. This often finds names that no public source knows. Warning: Connects directly to the target. Turn it off on a program that allows passive work only; expect fewer results. |
| Ports to read certificates from (`-p`) | Ports 80 and 443. | list | Add ports such as 8443 when the target serves TLS elsewhere. Only used while active enumeration is on. |
| Try altered names (`-alts`) | On. | On or off | Tries variations of names it already found, such as dev2 after dev1. Useful when the target follows a naming pattern, otherwise mostly extra DNS queries. |
| Names to leave out (`-bl`) | Nothing is left out. | list | Amass never looks into these names. Use it for hosts that are out of scope or belong to a noisy CDN. Warning: Every subdomain below a name on this list is left out too. The scope target itself is refused. |
| DNS brute force (`-brute`) | On. | On or off | Tries the names from the built-in wordlist. It finds most on targets that public sources know little about. Warning: This is the slowest part of the scan. Turning it off makes the scan shorter and finds less. |
| DNS queries per second in total (`-dns-qps`) | No total limit. Only the limit per resolver applies. | 0 to 50000 | Caps all DNS traffic of the scan together. Set it when your own connection or the program's rules limit how much you may send. Warning: With a very low value the scan reaches its time limit before it is done. |
| Deepest level to brute force (`-max-depth`) | No limit. | Min 3 | The largest number of name parts to brute force, such as 4 for a.b.example.com. Lower it to keep a large scan short. Warning: Values below 3 are refused, because they can stop brute forcing altogether. |
| Names needed before going one level deeper (`-min-for-recursive`) | 2. Amass brute forces below a name once it has found two names there. | 1 to 10 | Raise it to go deeper in fewer places and finish sooner. Lower it to 1 to go deeper everywhere. |
| Do not brute force deeper levels (`-norecursive`) | Off. Deeper levels are brute forced too. | On or off | Keeps very large targets manageable by checking the first level only. Warning: Names below the first level are then only found through public sources. |
| DNS queries per second for each untrusted resolver (`-rqps`) | The Amass rate limit from Settings, 10 by default. 0 means no limit. | 0 to 10000 | The main speed control. With 20 resolvers, 10 per resolver is about 200 queries per second in total. A value here wins over the one in Settings. |
| Time limit (`-timeout`) | 60 minutes. | 1 to 1440 minutes | Amass stops after this time and keeps what it has found. Raise it for large targets. Warning: With a short limit the scan can end before it is complete. If Amass does not stop by itself, the framework stops it five minutes later. |
| DNS queries per second for each trusted resolver (`-trqps`) | The built-in limit of Amass. | 0 to 10000 | Trusted resolvers confirm every name at the end of the scan. Raise it to finish a large scan sooner, lower it if they start to refuse queries. |
| Trusted DNS resolvers (`-tr`) | The built-in list of Amass. | list | These servers confirm the names that the untrusted resolvers found. Warning: Names that a trusted resolver cannot confirm are dropped, so use servers you know work. |
| Untrusted DNS resolvers (`-r`) | 20 public resolvers, such as Google, Cloudflare and Quad9. | list | These servers do the bulk of the lookups, so they decide how fast brute forcing goes. Replace them if you run your own. Warning: If they do not answer, brute forcing finds nothing and only names from public sources remain. |
| Global rate limit (Settings, Rate limits) | `10` | 1 to 50 | DNS queries per second to each resolver. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Amass Enum** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> Amass Enum sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/amass-enum-company/run/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/amass-enum-company/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/amass-enum-company/{scan_id}/cloud-domains` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/amass-enum-company/{scan_id}/raw-results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/amass-enum-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/amass-enum-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/amass-intel-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/amass-intel-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
