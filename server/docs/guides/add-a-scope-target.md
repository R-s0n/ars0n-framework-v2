---
title: Add a scope target
type: how-to
summary: A company, a wildcard or a single URL.
---

## Before you start

- Sign in to Ars0n Framework v2. Both `admin` and `member` users can create scope targets.
- Confirm you have written authorization to test the target. See [Test only what you may](../start/test-only-what-you-may.md).
- Decide which target type fits your scope: **Company**, **Wildcard**, or **URL**. See [Which workflow do I need?](../start/which-workflow-do-i-need.md).

## Steps

1. Open the target switcher dropdown in the top bar (or open **Scope targets**), then click **Add scope target**.
2. Choose one of the three active target types in the top card row:
   - **Company:** Enter the organization name (for example `Northwind Group`).
   - **Wildcard:** Enter the wildcard domain (for example `*.northwind.example`).
   - **URL:** Enter the full web application or API origin (for example `https://app.northwind.example`).
     It covers this host, plus the hosts you open while recording or allow later. Does your program list the whole domain, such as `*.northwind.example`? Then check **Include the whole domain**. See [What a URL target covers](./set-scope-rules.md#what-a-url-target-covers).
   Cards marked **Under construction** are planned future target types and cannot be created yet.
3. Optional: choose a custom workflow in the **Workflow** dropdown if you have created one for that target type. Leave the default built-in workflow if you are not sure.
4. Choose target visibility:
   - Leave **Restrict this target to me, invited collaborators and admins** unchecked for a `workspace` target (visible to signed-in users on the instance).
   - Check it for a `restricted` target (visible only to you, people you explicitly add, and admins).
5. Click **Add scope target**.

## Check that it worked

- The new target opens immediately and its name appears in the target switcher dropdown.
- The left rail updates to show the steps for that target's workflow (Company, Wildcard, or URL), and the browser address includes `?t=<target-id>`.
- If the same target already exists, the dialog flags the duplicate so you can switch to it instead of creating a second copy.

## If something goes wrong

- **Invalid target format:** Make sure Wildcard targets start with `*.` (such as `*.northwind.example`) and URL targets include `http://` or `https://`.
- **Target type rejected with HTTP 400:** Only `Company`, `Wildcard`, and `URL` targets are active today. Planned target types cannot be submitted through the UI or API.
- **Want to add many targets at once:** Import a program scope instead of typing them one by one. See [Import a scope from HackerOne or a CSV file](./import-a-scope-from-hackerone-or-a-csv-file.md).

## Related pages

- [Import a scope from HackerOne or a CSV file](./import-a-scope-from-hackerone-or-a-csv-file.md)
- [Set scope rules](./set-scope-rules.md)
- [Share a target](../run/share-a-target.md)
- [Delete a target and its data](./delete-a-target-and-its-data.md)
