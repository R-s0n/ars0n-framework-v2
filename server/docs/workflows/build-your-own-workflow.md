---
title: Build your own workflow
type: how-to
summary: Combine built-in lessons, steps by hand, and other workflows into a reusable workflow of your own.
---

## Before you start

- Sign in to Ars0n Framework v2. Any signed-in user (`member` or `admin`) can create a workflow or clone a built-in one.
- Decide which base target type your workflow belongs to: **Company**, **Wildcard**, or **URL**. Every custom workflow keeps its base type so scans, Auto scan, progress tracking, and the workflow rail stay wired to the right tools.

## Steps

### 1. Start empty, or clone a built-in workflow

Click **Workflows** in the top bar, then do one of these:

- **Start empty:** Click **New workflow**, type a name, and choose **Company**, **Wildcard**, or **URL**. The board opens without steps. Click a step on the left, or drag it onto the board. In the **List** view, all built-in steps are there but switched off.
- **Clone:** Under **Ready to use**, find **Company**, **Wildcard**, or **URL** and click **Clone**. Ars0n Framework creates a copy (for example `URL copy`) and opens the workflow editor immediately.

You can't change the target type of a workflow later.

### 2. Edit steps, add steps by hand, and nest other workflows

1. Rename the workflow in the right-hand inspector (1 to 60 characters). The header shows how many of the 5 allowed nesting levels this workflow currently uses (for example `2 of 5 levels`), including any parent workflows that contain it.
2. Turn off built-in steps you do not want using each row's switch, or click **Add a built-in step** to turn one back on.
3. Click **Add a step by hand** to create a manual lesson (`kind: "manual"`):
   - Give it a title (up to 36 characters), choose its **Category** (**Recon**, **Enumeration**, or **Testing**; defaults to Recon on Company and Wildcard workflows and Enumeration on URL workflows), and add plain-text instructions (up to 2,000 characters).
   - Instructions are always shown as plain text (no Markdown, HTML, or clickable links) so shared workflow files stay safe to read.
   - Inside a target workspace, a step by hand has a single **Mark as done** button (plus **Skip**).
4. Click **Your own step** to add a custom step (`kind: "custom"`) for your own Docker tools (either a blank step or an independent copy of a step template from **Library**), choose its **Category** (**Recon**, **Enumeration**, or **Testing**) in the inspector, or select any built-in step and use **Add your own tool** in the inspector to attach tools that fit this workflow's target type. Per-step setting values are saved on the workflow step. Built-in steps always keep their built-in category, and nested workflow steps take the categories of the lessons inside them.
5. Click **Add another workflow** to nest another custom workflow of the same target type directly inside this one (worked on the same target):
   - Workflows that cannot be added (because they are a different target type, would create a loop, or would exceed 5 levels) stay listed with the exact reason they are disabled.
   - Nested workflows appear in the step list as raised stacked boxes. Click the chevron to preview their lessons read-only, or click **Open this workflow** to edit the inner workflow directly.
5. Reorder or group steps inside the workflow (up to 3 step levels, 100 steps, and 64 KB per workflow):
   - Drag rows with your mouse, **or**
   - Use **Move up**, **Move down**, and **Sits under** on the selected step. These work with the keyboard.
6. Select any built-in step to customize it in the inspector:
   - Uncheck individual tools you want to hide (`off_tools`).
   - On a built-in child handoff step (**Wildcard workflow** or **URL workflow**), use **Uses** to choose which custom workflow new child targets inherit.
7. If a step needs something that no earlier step finds, the editor says so and offers to add the missing step. You can save the workflow anyway.
8. Click **Save workflow**.

### 3. Assign the custom workflow to a target

- **For a new target:** Pick your custom workflow in the **Workflow** dropdown inside **Add scope target**.
- **For an existing target:** Switch the target's workflow in the Overview workflow selector or the **Scope targets** table. Switching workflows keeps all saved scan results and marks.

### 4. Share workflows via version 3 JSON export and import

- Click **Export** on any custom workflow to download a `<slug>.workflow.json` file (`ars0n-workflow` format version 3). If the workflow contains other custom workflows or custom tools, the export bundles them automatically alongside board positions (`x`, `y`), extra lines (`after`), and moved scan tools (`moved_tools`).
- On the **Workflows** catalog page, click **Import a workflow** to upload a version 1, version 2, or version 3 workflow file (up to 20 workflows, 50 custom tools, and 256 KB). Files carrying custom tools show every image, command, and output for review before anything is saved or pulled.
- Imports run on the server in one locked transaction (`POST /api/workflows/import`), validate every cycle, depth, and size rule, remap internal workflow and tool references, reuse identical tools without overwriting existing ones, and always create new workflows owned by you.

## Check that it worked

- Open a target using your custom workflow. The left rail displays your lessons, steps by hand, and stacked nested workflow boxes with server-computed progress percentages.
- Opening a lesson inside a nested workflow uses a multi-segment URL such as `#/url/token-checks/check-jwt?t=<target-id>`.
- If you run **Auto scan** on a Wildcard target using a custom workflow, omitted steps and disabled tools are skipped automatically while Auto scan keeps its standard order.

## If something goes wrong

- **Save is refused with a depth or cycle error:** The server checks both what is inside your workflow and every parent workflow that contains it. If adding a nested workflow pushes a parent past 5 levels, the error names that parent workflow.
- **Deleting a workflow returns an in-use error (`409`):** A workflow referenced inside another workflow cannot be deleted until you remove it from the named parent workflows first. Deleting an unreferenced workflow never deletes scan results; any targets using it switch back to the default workflow.
- **The import is refused:** Confirm the file is valid JSON under 256 KB, contains at most 20 workflows and 50 custom tools, uses `ars0n-workflow` version 1, 2, or 3, has no cycles, and stays within 5 nesting levels.

## Related pages

- [How workflows work](./how-workflows-work.md)
- [Back to recon](./back-to-recon.md)
- [The workflow board](./the-workflow-board.md)
- [Bring your own tool](./bring-your-own-tool.md)
- [A workflow inside a workflow](./a-workflow-inside-a-workflow.md)
- [Scan a wildcard automatically](../guides/scan-a-wildcard-automatically.md)
- [Files it reads and writes](../reference/files-it-reads-and-writes.md)
