---
title: SSRFmap
type: tool
summary: Port scans and file reads through a confirmed SSRF.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Server-side request forgery](../workflows/url/redirect-ssrf.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-ssrfmap-1` |
| Upstream | https://github.com/swisskyrepo/SSRFmap |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Server-side request forgery](../workflows/url/redirect-ssrf.md).
2. On the **SSRFmap** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Domain for a zone transfer (`--ldomain`) | Tool default | string | Used only by the module axfr. |
| Level (`--level`) | 1 | int | 1 to 5. A higher level scans more addresses. |
| What to do with the finding (`-m`) | portscan | portscan, networkscan, readfiles, aws, gce, alibaba, digitalocean, consul, docker, github, zabbix, memcache, redis, mysql, postgres, fastcgi, tomcat, smtp, axfr, socksproxy, smbhash, custom | Aws, gce, alibaba and digitalocean read cloud data. Readfiles reads files. Most others talk to services inside the network and can change them, so choose with care. |
| Proxy (`--proxy`) | http://127.0.0.1:8080 | string | Use an address the SSRFmap container can reach. |
| Always use HTTPS (`--ssl`) | off | On or off | An https target already uses it. Certificates are never checked. |
| Files to read (`--rfiles`) | /etc/passwd | string | Used only by the module readfiles. |
| User agent (`--uagent`) | Tool default | string | Passed to tool runner. |
| Detailed output (`-v`) | Tool default | On or off | Passed to tool runner. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **SSRFmap** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> SSRFmap sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> SSRFmap exploits an SSRF that has already been found; it has no detection step of its own and assumes the parameter it is given is vulnerable. It becomes eligible on a vector once EITHER detector has found something there, the framework's own probe or Nuclei DAST, and it defaults to portscan, because its other modules read files and talk to internal databases on someone else's network.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/redirect-ssrf/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/redirect-ssrf/tools` | Signed-in user (api:read) |
| `GET` | `/api/redirect-ssrf/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/redirect-ssrf/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/redirect-ssrf/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/redirect-ssrf/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/redirect-ssrf/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/redirect-ssrf/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `manage_redirect` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
