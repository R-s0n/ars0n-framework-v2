---
title: Amass Intel
type: tool
summary: ASNs and network ranges the company owns.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Company: ASN and network ranges](../workflows/company/network-ranges.md) |
| Touches the target | Queries public or third-party sources (does not probe target directly) |
| Needs | No API key required |
| Gives you | network ranges |
| Upstream | https://github.com/OWASP/Amass |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Company: ASN and network ranges](../workflows/company/network-ranges.md).
2. On the **Amass Intel** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Active mode (attempt certificate name grabs) (`-active`) | Off in amass. The runner hardcodes it ON today. | On or off | Active mode is the difference between a purely OSINT lookup and one that connects to the target's own infrastructure. Some programmes forbid the latter, so an operator needs to be able to turn it off and needs the screen to say it is currently on. Warning: SEMANTICS UNVERIFIED ON THE -org PATH. Certificate name grabbing is a property of NAME enumeration and the runner supplies no -d and no -df, only -org. Every A/B run available returned zero output with and without it, which proves nothing either way. Assume it sends traffic at the target until measured otherwise: on a passive-only programme leaving it on is a scope violation, and turning it off is a coverage cut that leaves no trace because the scan still exits 0. |
| Ports used for certificate name grabbing (`-p`) | Unset; --help states the default is 80,443. The runner sets none. | list | Targets serving TLS on 8443 or 9443 yield certificate SANs the default two ports never see. Warning: Inert unless activeMode is on, and possibly inert regardless on the -org path for the same reason activeMode is: there is no -d seed for a name grab to work from. The UI greys it out when activeMode is off rather than accepting a value that does nothing. |
| Maximum concurrent DNS queries (`-max-dns-queries`) | Unset. `intel -h` states no default and the runner sets none. | 1 to 20000 | It is the ONLY DNS throttle on the intel subcommand. `intel -h` lists no -dns-qps, -rqps or -trqps at all, so the rate vocabulary the Wildcard screen offers for `enum` does not exist here and must not be copied over. Warning: `amass enum -h` marks this flag 'Deprecated flag to be replaced by dns-qps in version 4.0', but `intel -h` on the SAME v4.2.0 binary carries no deprecation note and offers no replacement, so which is true for intel is unknown. A very low value would throttle rather than error, so a bad value produces a slow or truncated run stored as a success. |
| Preferred DNS resolvers (`-r`) | Unset. amass uses its built-in resolver pool. --help: 'IP addresses of preferred DNS resolvers (can be used multiple times)'. | list | Operators with their own resolver fleet, or working from a network where public resolvers are hijacked or blocked, need to redirect resolution. This is the same flag the Wildcard workflow exposes for `enum`, where it was measured accepted. Warning: NOT MEASURED ON THE intel SUBCOMMAND. An -org search may do little or no DNS work, in which case this does nothing at all. If it does resolve, the Wildcard finding applies: a list of dead resolvers degrades the run silently, exit 0, fewer or zero results, and intel writes nothing to stderr even with -v. A loopback address is refused on save because inside the ephemeral container nothing is listening there. |
| Enumeration time limit (`-timeout`) | The runner hardcodes 120, which is TWO HOURS. amass's own default of 0 means no wall-clock cap at all. | 1 to 1440 minutes | The only stated bound on how long the Company network-discovery phase blocks. The unit is MINUTES, not seconds: an operator typing 300 expecting five minutes is asking for five hours. Warning: MEASURED NOT TO WORK ON THIS CODE PATH. `intel -org Cloudflare -whois -active -timeout 1` was still running at 14m21s when it had to be killed by hand, having stopped producing output after about two minutes. Whatever -timeout bounds in `intel -org`, it is not the wall clock. Do NOT read this field as a guarantee that the scan stops: ExecuteAmassIntelScan uses plain exec.Command with no context deadline, so nothing in the framework can kill the child either. The honest fix is a Go-side deadline in the runner, and until that exists this field is advisory. 0 is refused because it means unbounded on a process nothing can stop. |
| Run provided domains through reverse whois (`-whois`) | Off in amass. The runner hardcodes it ON today. | On or off | Reverse whois is how amass turns one registrant into a family of sibling domains, which is exactly what a Company workflow wants. Warning: ALMOST CERTAINLY INERT AS THE RUNNER USES IT, and that is the reason it is shown rather than hidden. --help says 'All provided domains are run through reverse whois' and the usage line pairs it explicitly with -d. The runner passes NO -d and NO -df, so there are no provided domains for it to act on, and `-org Anthropic` and `-org Anthropic -whois` were measured byte-identical (both empty). Do not read a value here as evidence that reverse whois ran. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Amass Intel** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> Amass Intel queries external public or keyed sources rather than probing the target directly. Keep API rate limits in mind and only work on targets you are authorized to test.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `GET` | `/api/amass-intel-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/amass-intel-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/amass-intel/network-range/{id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/amass-intel/run` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/amass-intel/scan/{scan_id}/network-ranges` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/amass-intel/{scanID}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/amass-intel/{scan_id}/asn` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/amass-intel/{scan_id}/networks` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
