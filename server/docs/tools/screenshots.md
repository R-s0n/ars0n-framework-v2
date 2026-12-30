---
title: Screenshots
type: tool
summary: Screenshots of every live web server.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Company: Live web servers (on-prem)](../workflows/company/live-web-servers.md); [Wildcard: Decision point](../workflows/wildcard/decision-point.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | servers profiled |
| Container | `ars0n-framework-v2-nuclei-1 and ars0n-framework-v2-katana-1`, `ars0n-framework-v2-nuclei-1` |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Company: Live web servers (on-prem)](../workflows/company/live-web-servers.md).
2. On the **Metadata reconnaissance** card, press **Configure** if this tool exposes per-target options.
3. Press **Capture** to start the run and monitor progress on the card or in **Activity**.

In the Company workflow this step has no settings. It always does everything: screenshots, a crawl with Katana, certificates, technologies, and last a search for hidden paths with ffuf. The settings below are for the Wildcard workflow.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Katana requests at the same time (`-c`) | 15. | 1 to 100 | Raise it for a faster crawl, lower it for a fragile site. |
| Katana crawl depth (`-d`) | 2. | 1 to 10 | How many links deep Katana goes. Higher values take much longer. |
| Katana request time limit (`-timeout`) | 30 seconds. | 1 to 300 seconds | How long to wait for a page. Raise it for slow sites. |
| Search for hidden paths with ffuf | Off. | On or off | Finds pages that no link points to. This is the slowest step and sends the most requests: every path of the ffuf wordlist to every live web server. |
| Crawl with Katana | Off. | On or off | Crawls each live web server and stores the links it finds. |
| Read TLS certificates | On. | On or off | Stores the certificate details of each live web server. |
| Take screenshots | On. | On or off | Takes a screenshot of each live web server. |
| Detect technologies | On. | On or off | Runs the Nuclei technology templates against each live web server. |
| Web servers to leave out | None. Every live web server is read. | list | The full address of each web server this step must not contact, as httpx reports it. |
| Pages at the same time (`-hbs`) | The value from Settings > Rate limits, 5 by default. | 1 to 20 | Each open page needs about 120 MB of memory. More pages rarely make the scan faster. Warning: On a computer with little memory, a high number makes pages fail, and those sites have no screenshot. |
| Retries (`-retries`) | 1. | 0 to 5 | How often a page that failed to load is tried again. |
| Use the installed browser (`-sc`) | Off. | On or off | Uses the browser that is part of the container. Turn it on if screenshots fail because the scan tries to download a browser. |
| Page time limit (`-timeout`) | 10 seconds. | 1 to 120 seconds | How long to wait for a page. Raise it for slow sites; a large scan then takes longer. |
| Global rate limit (Settings, Rate limits) | `5` | 1 to 20 | Pages open at the same time. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Metadata reconnaissance** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> Metadata reconnaissance sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `GET` | `/api/ip-port-scan/{scan_id}/metadata-results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/ip-port-scan/{scan_id}/metadata-scans` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/metadata/run` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/metadata/run-company` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/metadata/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/metadata/{scan_id}/cancel` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/nuclei-screenshot/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/nuclei-screenshot/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
