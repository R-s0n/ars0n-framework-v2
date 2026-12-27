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
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Follow redirects (`--allow_redirects`) | Tool default | On or off | Passed to tool runner. |
| Extension the target accepts (`-A`) | found automatically | string | found automatically |
| Upload the EICAR test file | off | On or off | A harmless file that virus scanners react to, so the target may notice it. |
| Send the file as Base64 (`--base64`) | off | On or off | off |
| Continue after the first success (`-c`) | off | On or off | off |
| Upload harmless files | on | On or off | Used unless you choose one of the other two. |
| Requests that upload a file | Tool default | csv | Choose requests that already upload a file without an error. The scan changes them. |
| Leave out these modules (`-x`) | none | string | none |
| Upload web shells | off | On or off | Leaves code on the target that anyone who finds it can run. Turn it on only if you have permission, and remove the files afterwards. |
| Extension to get past the filter (`-E`) | php | string | A file type that the target should refuse. The scan does not run without it. |
| Text on the page after a refused upload (`-f`) | Tool default | string | Passed to tool runner. |
| Use only these modules (`-i`) | all | string | all |
| Accept invalid certificates (`-k`) | off | On or off | off |
| Use PATCH (`-Pa`) | off | On or off | off |
| Proxy (`-p`) | http://127.0.0.1:8080 | string | Use an address the Upload_Bypass container can reach. |
| Use PUT (`-P`) | off | On or off | off |
| Pause between requests (`-rl`) | Tool default | int | In milliseconds. |
| Status code of an accepted upload (`-S`) | Tool default | int | Passed to tool runner. |
| Text on the page after an accepted upload (`-s`) | Tool default | string | Set this, the text for a refused upload, or the status code. Only one of the three is used. |
| Request timeout (`-t`) | 8 seconds | int | 8 seconds |
| Folder of the uploaded files (`-D`) | /uploads | string | Set it if you know where the target stores uploads. |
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
