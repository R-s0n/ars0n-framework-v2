---
title: Keyboard shortcuts
type: reference
summary: All of them on one page.
---

## The list

These keyboard shortcuts are wired directly in the Ars0n Framework v2 interface:

| Shortcut | Where it works | What it does |
| --- | --- | --- |
| `Ctrl K` (`Cmd K` on macOS) | **Docs** tab and whenever the right **Help panel** is open | Opens the documentation search modal and focuses the search input immediately. |
| `ArrowDown` / `ArrowUp` | **Docs search** modal | Moves through search results across Pages, Tools, Settings, Error messages, and Knowledge base. |
| `Enter` | **Docs search** modal | Opens the highlighted search result (or the top hit). |
| `Escape` | **Docs search** modal, **Activity** drawer, modals, inline rename boxes, and **Target switcher** | Closes the open dialog, drawer, or dropdown (or cancels an inline rename) and returns focus to where you were. |
| `ArrowDown` | **Target switcher** button (when closed) | Opens the target switcher dropdown and moves into the filter and target list. |
| `ArrowDown` / `ArrowUp` and `Enter` | **Target switcher** dropdown (when open) | Steps through parent and indented child targets and activates the highlighted target. |
| `ArrowDown` / `ArrowUp` and `Enter` | **Workflow rail** filter box | Moves through filtered workflow steps and jumps to the selected step. |
| `Ctrl S` (`Cmd S` on macOS) | **Notes** editor | Saves the current target note immediately. |
| `Enter` or `Space` | **Request Repeater** variants and **Flow** nodes | Selects or loads the focused request variant or flow step. |
| `Tab` / `Shift Tab` + `Enter` | **Workflow editor** (`#/workflows/<id>`) | Reorder and nest workflow steps without a mouse using the **Move up**, **Move down**, and **Move under** controls on each step row. |
| Browser `Alt Left` (`Cmd [` on macOS) | Anywhere in the workspace | Navigates cleanly back through targets and steps because every target URL includes `?t=<target-id>`. |

## Notes

- Pressing `Escape` inside **Settings** or **Notes** with unsaved edits prompts before discarding your work so you do not lose changes accidentally.
- All top-bar menus, step tree items, modal dialogs, and Docs navigation links are reachable with standard `Tab`, `Shift Tab`, `Enter`, and `Space` keyboard navigation.

## Related pages

- [A tour of the app](../start/a-tour-of-the-app.md)
- [Build your own workflow](../workflows/build-your-own-workflow.md)
- [Take notes](../guides/take-notes.md)
