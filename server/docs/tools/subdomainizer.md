---
title: Subdomainizer
type: tool
summary: Subdomains and secrets found in JavaScript files.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Wildcard: JavaScript and link discovery](../workflows/wildcard/javascript-discovery.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | subdomains |
| Container | `ars0n-framework-v2-subdomainizer-1` |
| Upstream | https://github.com/nsonaniya2010/SubDomainizer |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Wildcard: JavaScript and link discovery](../workflows/wildcard/javascript-discovery.md).
2. On the **Subdomainizer** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Keep cloud service URLs | Not passed at all today, so the cloud URLs SubDomainizer finds on every run are discarded. The flag is -cop and it takes a FILENAME, which the runner must own. | On or off | SubDomainizer collects cloud service URLs (S3 and friends) during the same pass it already does for free; -cop is only the instruction to write them out (savecloudresults, lines 653-659). This is free attack surface the workflow currently throws away. Warning: It composes no argument on its own, because the runner has to supply the path and read the file back before the mount directory is deleted. Until that wiring exists this switch changes nothing. |
| Keep secrets found in GitHub | Not passed by the runner. The flag is -gop and it takes a FILENAME, which is why it is owned and this is a switch: the runner has to own the path because it also reads the file back. | On or off | Only meaningful with gitScan on. Warning: SubDomainizer.py:875 gates the write on `isGit and github_secrets`, so an EMPTY result writes no file at all. Whatever reads it back must tolerate a missing file rather than treating it as an error, or every clean run becomes a scan failure. |
| Keep secrets found in page and JavaScript | The runner ALREADY passes -sop /tmp/subdomainizer-mounts/secrets.txt on every run, never reads that file, and rm -rf's the directory at javaScriptLinkDiscovery.go:638. | On or off | THE WORK IS ALREADY BEING DONE AND PAID FOR ON EVERY WILDCARD SCAN; only the read-back is missing. The format written by savesecretsresults (lines 660-666) is `<secret> \| <location>` per line. This is close to free value. Warning: Like the other two collect switches it composes no argument, because the runner owns the filename. Turning it OFF would be the only change that reaches the command line today, and it would silently empty an output nothing currently reads anyway. |
| Cookie (`-c`) | Not passed. SubDomainizer.py:75-76 sets a Cookie header only when -c is given. | string | Authenticated JavaScript bundles reference internal API hosts the anonymous bundle does not. Use double quotes around the value if it contains more than one cookie, per the tool's own help. Warning: A session credential stored in plaintext in the settings blob and echoed back on every read. |
| Additional root domains to harvest (`-d`) | Not passed. SubDomainizer only extracts subdomains of the domain derived from the -u URL. | string | SubDomainizer.py:692 compiles the value with custom_domains_regex (lines 524-530), building `[a-zA-Z0-9][0-9a-zA-Z\-.]*\.<domain>` per entry and ORing them together. That is how you catch the target's OTHER brands and acquisition domains referenced from the same JavaScript bundles, which on a wildcard engagement with several in-scope roots is exactly what you want. Verified accepted: -d iana.org ran cleanly. Warning: Format is comma separated with NO SPACES after the commas. A space becomes part of the regex, and the result is a pattern that matches nothing rather than an error. |
| Search GitHub for subdomains and secrets (`-g`) | Off. Only the target's own pages and JavaScript are scanned. | On or off | SubDomainizer.py:799-818 searches GitHub for content mentioning the domain and runs the same subdomain and secret regexes over what it finds. Internal hostnames leak into public repositories constantly. Warning: VERIFIED HARD FAILURE: -g REQUIRES -gt. gitArgError at SubDomainizer.py:101-116 reduces to `if gitToken is None: sys.exit(1)`, because isGit comes from action='store_true' and is therefore never None. Reproduced: with -g and no token the tool printed "Either both '-g' and '-gt' arguments are required or none required. Exiting..." and exited 1. The runner treats a non-zero exit as a per-URL failure, logs a WARN and continues, so turning this on WITHOUT a token skips EVERY live host and stores the scan as 'No results found' with no visible cause. The UI must make gitToken mandatory whenever this is on. The reverse is harmless: a token without -g simply never triggers the scan. |
| GitHub token (`-gt`) | Not passed. | string | Sent as `Authorization: token <value>` at SubDomainizer.py:553 and 583. Without it the GitHub search API is unusable. Warning: A CREDENTIAL, and it must be stored the way the framework stores its other API keys rather than in the plain settings blob, where it is echoed back on every read. It is also inert on its own: line 799 requires both -g and -gt, so a token with gitScan off does nothing. |
| Subject Alternative Name expansion (`-san`) | Not passed, so no certificate SAN expansion happens at all. Leave it unset for off: the tool's own help lists only 'all' and 'same', so there is no third value to send. | same, all | After the normal scan, SubDomainizer opens a TLS connection to port 443 on every host it found and walks the SAN list of each certificate, queueing what it discovers and repeating. 'same' keeps only names under the same registrable domain. On shared or SAN-heavy infrastructure this finds hosts nothing else in the workflow will. Verified accepted: `-san same` against www.iana.org ran the SAN phase and reported 'No SANs found'. Warning: TWO PROBLEMS, BOTH MUST BE FIXED BEFORE THIS IS OFFERED. (1) IT PRODUCES NOTHING THE FRAMEWORK CAN SEE. The SAN block at SubDomainizer.py:884-925 only prints its discoveries; it never adds them to finalset, finalset is what savedata() writes to the -o file, and the -o file is the ONLY thing the runner reads. Worse, savedata() runs at line 833, BEFORE the SAN block, so the ordering makes it structurally impossible. Verified: the output file after a -san run contained only the seed host. Shipping this switch without also parsing stdout gives the operator a control that provably changes nothing. (2) 'all' IS A SCOPE ESCAPE: it follows certificate SANs onto unrelated registrable domains, including whatever else is parked on a shared load balancer, and each hop is a live TCP connection to port 443. If only one value is offered, offer 'same'. |
| Verify TLS certificates (`-k`) | INVERTED FLAG, AND THE FLAG IS THE OFF STATE. -k is --nossl, 'Use it when SSL certificate is not verified', confirmed against the installed 2.1 help. The runner ALWAYS passes -k, so verification is OFF today, and this setting must default to off (flag present) to preserve that. | On or off | Wildcard targets routinely serve certificates that do not match the brute-forced hostname, which is exactly why -k is hardcoded. Warning: TURNING VERIFICATION ON CAN EMPTY AN ENTIRE SCAN. Omitting -k makes every host with a mismatched or self-signed certificate raise a connection error, and SubDomainizer.py:781-791 catches requests.exceptions.ConnectionError and calls sys.exit(1), which the runner turns into a skipped URL. Label it clearly as the INVERSE of the flag so nobody reads 'verify off' as 'flag off'. Note this corrects an earlier description in this registry that had -k as a secrets switch: it is not, it is TLS. |
| Global rate limit (Settings, Rate limits) | `5` | 1 to 20 | JavaScript analysis request rate. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Subdomainizer** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> Subdomainizer sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `GET` | `/api/scopetarget/{id}/scans/subdomainizer` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/subdomainizer/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/subdomainizer/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
