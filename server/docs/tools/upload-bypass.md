---
title: Upload_Bypass
type: tool
summary: File upload restriction bypasses from a saved request.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Miscellaneous](../workflows/url/misc.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-upload-bypass-1` |
| Upstream | https://github.com/sAjibuu/upload_bypass |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Miscellaneous](../workflows/url/misc.md).
2. On the **Upload_Bypass** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Follow redirects (`--allow_redirects`) | Tool default | On or off | Passed to tool runner. |
| Allowed extension (auto-detected if empty) (`-A`) | jpeg | string | jpeg |
| Upload the EICAR anti-malware test file | Tool default | On or off | Passed to tool runner. |
| Base64 encode the file data (`--base64`) | Tool default | On or off | Passed to tool runner. |
| Keep testing after the first success (`-c`) | Tool default | On or off | Passed to tool runner. |
| Upload harmless sample files | Tool default | On or off | Passed to tool runner. |
| Requests that upload a file (pick them below) | Tool default | csv | Passed to tool runner. |
| Exclude these modules (`-x`) | Tool default | string | Passed to tool runner. |
| Upload WEB SHELLS (leaves code on the target) | Tool default | On or off | Passed to tool runner. |
| Forbidden extension to try (`-E`) | php | string | php |
| Message shown on a rejected upload (`-f`) | Tool default | string | Passed to tool runner. |
| Only these modules (`-i`) | Tool default | string | Passed to tool runner. |
| Skip TLS verification (`-k`) | Tool default | On or off | Passed to tool runner. |
| Use PATCH instead of POST (`-Pa`) | Tool default | On or off | Passed to tool runner. |
| Proxy (`-p`) | Tool default | string | Passed to tool runner. |
| Use PUT instead of POST (`-P`) | Tool default | On or off | Passed to tool runner. |
| Delay between requests (ms) (`-rl`) | Tool default | int | Passed to tool runner. |
| Status code meaning success (`-S`) | Tool default | int | Passed to tool runner. |
| Message shown on a successful upload (`-s`) | Tool default | string | Passed to tool runner. |
| Timeout (s) (`-t`) | 8 | int | 8 |
| Where uploads land, if known (`-D`) | /uploads | string | /uploads |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **Upload_Bypass** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> Upload_Bypass sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> Upload_Bypass works from a request that ALREADY uploads a file successfully: every one of its techniques is a mutation of a working upload, so pick a request you know succeeds. It also cannot decide anything without being told how success looks, so give it a success message, a failure message or a status code. Uploading web shells is off unless you turn it on, because that leaves executable code on someone else's server.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/misc/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/misc/tools` | Signed-in user (api:read) |
| `GET` | `/api/misc/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/misc/{scope_target_id}/found-jwts` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/misc/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/misc/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/misc/{scope_target_id}/upload-candidates` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/misc/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |

**AI assistant:** Call `manage_misc` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
