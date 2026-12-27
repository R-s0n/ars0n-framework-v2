---
title: GitTools
type: tool
summary: Every commit of an exposed .git, rebuilt for searching.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Exposed Git directories](../workflows/url/exposed-git.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-gittools-1` |
| Upstream | https://github.com/internetwache/GitTools |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Exposed Git directories](../workflows/url/exposed-git.md).
2. On the **GitTools** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Folders with an open .git | https://example.com/app/ | csv | One per line. Enter the folder that contains .git. |
| Restore the files of every commit | off | On or off | Also finds secrets that were deleted later. Takes longer and needs more space. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **GitTools** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> GitTools sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> GitTools is used here as its Dumper and Extractor. Its Finder is not: that part only accepts bare domains and hardcodes http://, so it cannot look inside a directory and would miss an HTTPS-only host entirely. Both this and git-dumper recover the full history; what Extractor adds is a directory PER COMMIT, which is the convenient shape when the job is grepping every historical state at once rather than walking one repository with git log.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/exposed-git/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/exposed-git/tools` | Signed-in user (api:read) |
| `GET` | `/api/exposed-git/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/exposed-git/{scope_target_id}/candidate-endpoints` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/exposed-git/{scope_target_id}/git-endpoints` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/exposed-git/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/exposed-git/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/exposed-git/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |

**AI assistant:** Call `manage_exposed_git` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
