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

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Katana concurrency (`-c`) | 15, which is what the runner passes. | 1 to 100 | 15, which is what the runner passes. |
| Katana crawl depth (`-d`) | 2, which is what the runner passes. | 1 to 10 | Warning: Inert unless runKatana is on, and katana is OFF by default, so this is the option most likely to be set by someone who then sees no change at all. |
| Katana request timeout (`-timeout`) | 30, which is what the runner passes. The whole katana invocation is separately bounded by a context deadline in the runner, which is not configurable here. | 1 to 300 seconds | 30, which is what the runner passes. The whole katana invocation is separately bounded by a context deadline in the runner, which is not configurable here. |
| Crawl with Katana | OFF by default, which surprises people. The runner's default is runKatana=false. | On or off | Katana is what populates katana_results for each live host. With it off that column stays empty and nothing says why. |
| SSL certificate details | On. | On or off | On. |
| Capture screenshots | On. This is a framework-level switch rather than a tool flag: it decides whether the runner executes the nuclei headless screenshot command at all. | On or off | Screenshots are the most expensive part of the metadata step and the part most operators want on. Configure the screenshot command itself under the nuclei-screenshot tool. |
| Technology detection | On. Runs the nuclei http/technologies template set against each host. | On or off | On. Runs the nuclei http/technologies template set against each host. |
| Hosts per batch (`-bs`) | 25, which is what the runner passes. | 1 to 200 | 25, which is what the runner passes. |
| Concurrent templates (`-c`) | 25, which is what the runner passes. | 1 to 100 | Headless Chrome is the most memory-hungry thing this framework runs. This is the knob that decides how many browsers exist at once. Warning: Raising it on a constrained host gets the nuclei container OOM-killed mid-run, and the framework records the screenshot step as having produced fewer images rather than as having failed. |
| Rate limit (`-rl`) | 150, which is what the runner passes. | 1 to 1000 requests/sec | 150, which is what the runner passes. |
| Retries per host (`-retries`) | 1, which is what the runner passes. | 0 to 5 | 1, which is what the runner passes. |
| Use the container's installed Chrome (`-sc`) | Off, which is what the runner does today: it passes -headless and never -sc. | On or off | google-chrome is already installed at /usr/bin/google-chrome in ars0n-framework-v2-nuclei-1, which is the container this step runs in. Warning: MEASURED ON THIS EXACT CONTAINER, and it is a defect in the screenshot runner rather than a preference. `nuclei -headless` without -sc starts downloading chrome-linux.zip, about 150MB, from storage.googleapis.com AT SCAN TIME, despite the browser already being present; the same run with -sc completed RC=0 with no download. On an egress-filtered host that download is also how the screenshot step comes to produce no images. -sc is safe here only because this runner always passes -headless: on its own it exits with `[FTL] Program exiting: headless mode (-headless) is required if -ho, -sb, -sc or -lha are set`. |
| Per-page timeout (`-timeout`) | 10, which is what the runner passes. | 1 to 120 seconds | A slow-loading host holds a browser open for the whole timeout, so on a large target this is what decides whether the step finishes. |
| Global rate limit (Settings, Rate limits) | `20` | 1 to 100 | Concurrent screenshot captures. |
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
