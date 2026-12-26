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
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Domain for AXFR (`--ldomain`) | Tool default | string | Passed to tool runner. |
| Level (`--level`) | 1, and the range is 1-5. It widens the address range portscan and networkscan sweep | int | 1, and the range is 1-5. It widens the address range portscan and networkscan sweep |
| Modules (`-m`) | portscan. Anything beyond portscan, networkscan and the cloud metadata readers talks to internal services on someone else's network, so choose deliberately | portscan, networkscan, readfiles, aws, gce, alibaba, digitalocean, consul, docker, github, zabbix, memcache, redis, mysql, postgres, fastcgi, tomcat, smtp, axfr, socksproxy, smbhash, custom | portscan. Anything beyond portscan, networkscan and the cloud metadata readers talks to internal services on someone else's network, so choose deliberately |
| Proxy (`--proxy`) | Tool default | string | Passed to tool runner. |
| Use HTTPS without verification (`--ssl`) | Tool default | On or off | Passed to tool runner. |
| Files to read (`--rfiles`) | only used by the readfiles module | string | only used by the readfiles module |
| User agent (`--uagent`) | Tool default | string | Passed to tool runner. |
| Verbose (`-v`) | Tool default | On or off | Passed to tool runner. |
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

**AI assistant:** Call `manage_redirect_ssrf` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
