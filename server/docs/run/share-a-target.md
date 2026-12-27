---
title: Share a target
type: how-to
summary: Who can see it and who can change it.
---

## Before you start

- To change a target's visibility or add/remove collaborators, you must be the target's **`owner`** or an instance **`admin`**.
- Invite your teammate to the instance first if they do not have an account yet. See [Add people and set roles](./add-people-and-set-roles.md).

## Steps

### 1. Choose target visibility (`workspace` vs. `restricted`)

1. Open **Scope targets** (or click the access/share control for the active target).
2. Click **Access** on the target row to open the target access modal.
3. Choose the visibility mode:
   - **`workspace`:** Every signed-in user on the instance can view and work with the target according to workspace rules.
   - **`restricted`:** Only the target's creator/`owner`, explicitly added collaborators, and instance `admin` users can see or open the target.

> [!NOTE]
> **Child targets inherit restriction automatically.** Whenever you create a child Wildcard or URL target from inside a `restricted` parent Company or Wildcard target, the new child stays `restricted` and copies the parent's collaborators automatically.

### 2. Add collaborators and set per-target roles

1. In the target access modal, pick a teammate from the **Collaborator** dropdown.
2. Select their per-target role:
   - **`viewer`:** Can read scan results, endpoints, notes, and threat models, but cannot start scans, modify rules, or delete data.
   - **`editor`:** Can run scans, edit scope rules, replay requests, and write notes, but cannot delete the target or change who has access.
   - **`owner`:** Full control over the target, including managing collaborators, changing visibility, and deleting the target.
3. Click **Add collaborator**.
4. To change a teammate's role later or remove them, use the role selector or **Remove** action on their row.

## Check that it worked

- The teammate's name and role appear in the target's collaborator table immediately.
- When signed in as that teammate, the target appears in their target switcher (and their MCP/API calls obey the exact `viewer`, `editor`, or `owner` permission).

## If something goes wrong

- **Teammate does not appear in the dropdown:** Confirm they accepted their invite link and have an active account under **Team and audit log > Users**.
- **An `admin` edited a `restricted` target they were not listed on:** Admins have audited override capability; the API records `admin_override: true` in the security audit log whenever an admin exercises it.

## Related pages

- [Add people and set roles](./add-people-and-set-roles.md)
- [Roles and permissions](../reference/roles-and-permissions.md)
- [A workflow inside a workflow](../workflows/a-workflow-inside-a-workflow.md)
- [Choose what it may do](../assistants/choose-what-it-may-do.md)
