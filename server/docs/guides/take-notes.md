---
title: Take notes
type: how-to
summary: Notes for a target and for a threat.
---

## Before you start

- Sign in to Ars0n Framework v2 and select a scope target (or pick one inside the **Notes** window).
- You need edit permission on the target (`owner`, `editor`, or `admin`) to create, edit, or delete notes.

## Steps

### 1. Create and edit target notes

1. Click **Notes** in the top bar.
   The Notes window opens on your currently active target (you can switch targets with the dropdown at the top of the modal).
2. Click **New note** and enter a clear **Title** (for example `Northwind API auth observations` or `Potential IDOR on /api/invoices`).
3. Write your observations, URLs, reproduction requests, and open questions in the **Content** editor.
4. Click **Save** or press `Ctrl S` (`Cmd S` on macOS).
   If you try to switch notes or close the window with unsaved changes, Ars0n Framework warns you before discarding your edits.
5. Use the search box in the left list to filter notes by title or body text; notes sort automatically with the most recently updated note at the top.

### 2. Record threat-specific notes (STRIDE threat model)

1. Open a **URL** target and go to **Threat modeling** or **Threat model results** in the left rail.
2. Open any application question, security mechanism, notable object, or STRIDE threat entry.
3. Attach notes, evidence links, and status updates directly to that threat so your testing checklist and write-up evidence live together.

### 3. Share notes with an AI assistant

If you connect Claude Code or another MCP client with `mcp:read` / `mcp:hunt`, it can read and append to both target notes (`manage_notes`) and threat model notes (`manage_threat_model_notes`) so human and AI findings stay in one place.

## Check that it worked

- Your saved note appears at the top of the left note list with an updated timestamp and survives reloading the page.
- Notes are stored in PostgreSQL and are included automatically when you export that target as a `.rs0n` file.

## If something goes wrong

- **Save disabled or shows error:** Make sure both a scope target and a non-empty note title are filled in.
- **Cannot edit a shared target's notes:** Check that your role on that target is `editor` or `owner` (users with `viewer` access can read notes but cannot modify them).

## Related pages

- [Threat modeling](../workflows/url/threat-modeling.md)
- [Threat model results](../workflows/url/threat-model-results.md)
- [Export your data](./export-your-data.md)
- [Keyboard shortcuts](../reference/keyboard-shortcuts.md)
