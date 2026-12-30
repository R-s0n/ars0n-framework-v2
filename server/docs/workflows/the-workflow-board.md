---
title: The workflow board
type: how-to
summary: Arrange steps on a drag-and-drop board, connect inputs to outputs, move built-in scan tools, and share version 3 workflow files.
---

## Before you start

- Sign in to Ars0n Framework v2 (`member` or `admin`).
- Clone a built-in workflow or open any custom workflow from **Workflows**.
- On screens 900 pixels wide or wider, the workflow editor opens in **Board** view with a **Board / List** switch in the header. Below 900 pixels, the editor switches to **List** view automatically. Both views edit the exact same steps and connections.

## Steps

### 1. Arrange steps and pull lines between them

1. Drag any step card to reposition it, or click **Tidy up** to line steps up from left to right in columns by longest path with no overlaps and no lines hidden behind a step.
2. Opening an older workflow that has no saved positions runs **Tidy up** automatically in memory so it looks clean right away. Nothing is marked dirty or saved until you make a change.
3. Pull a line from the dot at the bottom right of a step (**Gives**) to the dot at the top left of another step (**Takes**):
   - Steps that accept that kind of output highlight with a red border and glow; steps that do not fit fade out.
   - Dropping a line on a non-fitting step does nothing.
   - The first incoming line stays in `parent` so sidebar numbering and lesson URLs keep working. Additional incoming lines are stored in `after`. If setting `parent` would push a branch deeper than 3 levels, the line is stored in `after` automatically.
   - In the target workspace, a step opens when **every** incoming line (`parent` and `after`) is done or skipped, in addition to any required target data.

### 2. Drag tools onto steps (built-in and yours)

1. Switch the left sidebar to **Tools** and drag any fitting tool onto a step card.
2. Steps that accept the tool's input kind light up in red and show **Drop it here**; non-fitting steps fade out.
3. Standalone built-in scan tools can move between steps of the same workflow type (including into custom steps). Moved tools keep their original step key so existing scan results and lesson progress are never lost. The 9 multi-step pipeline cards stay in their own step.
4. Click any tool inside a step to inspect its inputs, outputs, per-step settings (for custom tools), or **Take it out of this step**.

### 3. Use the board with the keyboard and Undo / Redo

- Use **Choose a step** (or `Tab` to a step card) to select a step.
- Press the **arrow keys** (`Shift + Arrow` for larger steps) to move the focused step, and **Delete** to remove it.
- In the right-hand **Details** panel, edit **Name**, choose **Category** (**Recon**, **Enumeration**, or **Testing**, with each category's meaning shown underneath) on manual and custom steps, and use **Gets ... from** checkboxes, **Connect to**, and **Add tool** to manage tools and connections without a pointer. Every change is announced in the status bar.
- Use **Undo** / **Redo** (`Ctrl+Z`, `Ctrl+Shift+Z`, `Ctrl+Y`) to step backward or forward across up to 60 changes, including **Tidy up**.

### 4. Share workflows with version 3 files

1. Click **Export** in **Workflows** or the workflow editor to download a `<slug>.workflow.json` file (`ars0n-workflow` version 3). Any nested custom workflows and custom tools referenced by the workflow are bundled inside the file.
2. On **Workflows**, click **Import a workflow** to load a version 1, version 2, or version 3 workflow file (up to 256 KB, 20 workflows, and 50 bundled tools).
3. When a file carries custom tools inside it, a review dialog lists every tool's **Docker image**, **command**, and **gives** before anything is saved or pulled. Importing a workflow with custom tools requires an admin and `ARS0N_CUSTOM_TOOLS=1`.
4. Imports run in a single database transaction and never overwrite an existing tool: a tool with identical content is reused automatically, and a tool with the same name but different content is created as a new tool.

## Check that it worked

- Switch between **Board** and **List** in the workflow editor header and confirm both show the same steps, tools, and connections.
- Click **Save workflow**, open a target assigned to the workflow, and confirm moved scan tools keep their completed checkmarks and downstream steps stay locked until all incoming lines finish or are skipped.

## If something goes wrong

- **Save is refused with a cycle or connection limit error:** The server checks all `parent` and `after` edges together for cycles, refuses more than 200 connections, checks that every coordinate is finite within +/-20,000, and keeps the 100-step, 3-level parent, 5-level workflow, and 500-lesson limits.
- **A tool will not drop on a step:** Check the step's **Takes** kind. Manual steps, nested workflow steps, and steps that already hold that tool do not accept the drop.

## Related pages

- [Build your own workflow](./build-your-own-workflow.md)
- [Back to recon](./back-to-recon.md)
- [Bring your own tool](./bring-your-own-tool.md)
- [A workflow inside a workflow](./a-workflow-inside-a-workflow.md)
- [Licenses](../security/licenses.md)
