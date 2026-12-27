---
title: git-dumper
type: tool
summary: A git repository rebuilt from an exposed .git.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Exposed Git directories](../workflows/url/exposed-git.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-git-dumper-1` |
| Upstream | https://github.com/arthaud/git-dumper |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Exposed Git directories](../workflows/url/exposed-git.md).
2. On the **git-dumper** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Folders with an open .git | https://example.com/app/ | csv | One per line. Enter the folder that contains .git. |
| Headers (`-H`) | Name=value | string | Sent with every request. |
| Requests at the same time (`-j`) | Tool default | int | Passed to tool runner. |
| Proxy (`--proxy`) | http://127.0.0.1:8080 | string | Use an address the git-dumper container can reach. |
| Attempts (`-r`) | Tool default | int | How often a file is tried. |
| Request timeout (`-t`) | Tool default | int | In seconds. |
| User agent (`-u`) | Tool default | string | Passed to tool runner. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **git-dumper** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> git-dumper sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> git-dumper rebuilds a repository from an exposed .git even when directory listing is off, by reading the index and the packed refs rather than crawling. Point it at the directory CONTAINING the .git. It downloads the whole object store, not just the current tree, so a secret committed and later deleted is still recoverable: measured, a token removed in a second commit came back from the first. The framework greps every object for credentials rather than only the checked-out files.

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
