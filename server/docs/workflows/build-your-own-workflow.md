---
title: Build your own workflow
type: how-to
summary: Combine steps you use into a workflow of your own.
---

## Before you start

- Sign in to Ars0n Framework v2. Any signed-in user (`member` or `admin`) can clone a built-in workflow and create custom workflows.
- Decide which base target type your workflow belongs to: **Company**, **Wildcard**, or **URL**. Every custom workflow keeps its base type so scans, Auto scan, and the workflow rail stay wired to the right tools.

## Steps

### 1. Clone a built-in workflow

1. Click **Workflows** in the top bar.
2. Under **Ready to use**, find **Company**, **Wildcard**, or **URL** and click **Clone**.
   Ars0n Framework creates a copy (for example `Wildcard copy`) and opens the workflow editor immediately.

### 2. Edit steps, order, tools, and nested workflows

1. Rename the workflow at the top of the editor (1 to 60 characters).
2. Turn off steps you do not want using each row's switch, or re-enable hidden base steps.
3. Reorder or nest steps:
   - Drag rows with your mouse, **or**
   - Use **Move up**, **Move down**, and **Sits under** on the selected step. These work with the keyboard.
4. Select any step to customize it in the right-hand inspector:
   - Uncheck individual tools you want to hide from that step (`off_tools`).
   - On a nested workflow step (**Wildcard workflow** or **URL workflow**), use **Uses** to choose which custom workflow new child targets created from this step should use by default.
5. Watch for dependency warnings: if you placed a step before its prerequisite or turned off a step that another step needs, the editor shows a warning with a one-click fix button.
6. Click **Save workflow**.

### 3. Assign the custom workflow to a target

- **For a new target:** Pick your custom workflow in the **Workflow** dropdown inside **Add scope target**.
- **For an existing target:** Switch the target's workflow in the target header or **Scope targets** table. Switching workflows changes only which steps and tools appear (and which steps Auto scan skips as `not_in_workflow`); no existing scan data is deleted.

### 4. Share workflows via JSON import and export

- Click **Export** on any custom workflow to download a `<slug>.workflow.json` file (`ars0n-workflow` format).
- On the **Workflows** catalog page, click **Import a workflow** to upload a workflow file. Untrusted JSON is validated strictly against allowed base keys, valid step IDs, and acyclic parent links before saving.

## Check that it worked

- Open a target using your custom workflow. The left rail displays only your enabled steps in your custom tree order with recalculated dotted numbers.
- If you run **Auto scan** on a Wildcard target using a trimmed custom workflow, omitted steps and disabled tools are skipped automatically.

## If something goes wrong

- **Deleting a custom workflow that targets still use:** Deleting a custom workflow never deletes scan results. Any target using that workflow switches cleanly back to its built-in default workflow.
- **The import is refused:** Confirm the file uses valid JSON with a supported `base` (`company`, `wildcard`, or `url`), recognized step IDs, and no circular parent references.

## Related pages

- [How workflows work](./how-workflows-work.md)
- [A workflow inside a workflow](./a-workflow-inside-a-workflow.md)
- [Scan a wildcard automatically](../guides/scan-a-wildcard-automatically.md)
- [Files it reads and writes](../reference/files-it-reads-and-writes.md)
