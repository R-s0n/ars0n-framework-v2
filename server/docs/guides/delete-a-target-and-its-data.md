---
title: Delete a target and its data
type: how-to
summary: What is removed and what stays.
---

## Before you start

- Check that you have permission to delete the target: you must be the target's `owner` (or an `admin`).
- Export a `.rs0n` backup first if you might want the target's scan history or notes later. See [Export your data](./export-your-data.md).

> [!WARNING]
> **Deleting a target cannot be undone.** All scans, subdomains, endpoints, request flows, notes, and findings stored directly on that target are removed permanently from PostgreSQL.

## Steps

1. Open **Scope targets** from the target switcher dropdown in the top bar.
2. Locate the target you want to remove (for example `*.northwind.example`).
3. Click **Delete** on that target's row.
4. Read the confirmation dialog carefully and confirm the deletion.

### What is removed vs. what stays

| Data item | What happens when you delete a target |
| --- | --- |
| Scans, subdomains, live servers, endpoints, attack vectors, request flows, notes, goals, and threat model rows for **this target** | **Removed permanently** via database cascade. |
| **Child targets** (such as Wildcards under a Company, or URLs under a Wildcard) | **Kept intact.** Their `parent_id` is set to `NULL` (`ON DELETE SET NULL`), so they become top-level targets with all their own scan data preserved. |
| **Custom workflows** the target used | **Kept intact.** Custom workflows remain available on the **Workflows** page for other targets. |
| **Global settings**, API keys, wordlists, and user accounts | **Kept intact.** |

## Check that it worked

- The deleted target disappears from the target switcher and the **Scope targets** list.
- If it had child targets, confirm those child targets still appear at the top level of the target switcher with their scan results intact.

## If something goes wrong

- **Delete button is disabled or returns `403`:** Only the target `owner` or an instance `admin` can delete a scope target.
- **Deleted a target by mistake:** Restore from your most recent `.rs0n` export ([Import a .rs0n file](./import-a-rs0n-file.md)) or full PostgreSQL backup ([Restore a backup](../run/restore-a-backup.md)).

## Related pages

- [Export your data](./export-your-data.md)
- [Import a .rs0n file](./import-a-rs0n-file.md)
- [A workflow inside a workflow](../workflows/a-workflow-inside-a-workflow.md)
- [Roles and permissions](../reference/roles-and-permissions.md)
