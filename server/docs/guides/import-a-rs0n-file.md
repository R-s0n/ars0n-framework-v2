---
title: Import a .rs0n file
type: how-to
summary: Old and new files, and what happens to duplicates.
---

## Before you start

- Importing `.rs0n` files (`/api/database-import` and `/api/database-import-url`) requires the **`admin`** role.
- Maximum upload size is **2 GB** (matching Caddy's `2048 MB` limit for admin bundle imports).
- Only import `.rs0n` files from sources you trust, such as your own exports or the official [Ars0n Framework v2 Scan Data Repository](https://github.com/R-s0n/ars0n-framework-v2-scan-data).

> [!NOTE]
> **Imports are always quiet.** Importing a `.rs0n` file never starts background network traffic. Auto scans that were running when the file was exported arrive marked as interrupted, and imported session keepers and self-refreshing tokens arrive switched off.

## Steps

### Option A: Upload a `.rs0n` file from your computer

1. Click **Settings** in the top bar, open the **Data** tab, and click **Import database**.
2. Keep **Upload file** selected and choose (or drag and drop) your `.rs0n` file.
3. Click **Import database** and wait for the upload progress bar and database merge summary to complete.

### Option B: Import directly from an HTTP/HTTPS URL

1. Open **Import database** in the same way and switch to **Import from URL**.
2. Paste the raw `https://` URL to a `.rs0n` archive (for example from GitHub Releases or the scan data repository).
3. Click **Import database**. The server validates the URL against SSRF rules (blocking loopback, private IPs, and cloud metadata) and gzip size guards before importing.

### How old files, parent links, duplicates, and redacted secrets behave

- **Older `.rs0n` files:** Exports of version `1.0` and `2.0` load like the current `2.1`, reporting exact inserted row counts. They have no end mark, so the import cannot check that they have every row. Older files that had two unfinished auto scans on one target are handled without dropping rows.
- **Parent-child links (`parent_id`):** Imports run a two-pass parent resolution. If both a parent target and its child target are in the file (or the parent already exists in your database), the link is preserved; if a child's parent is missing, the child imports cleanly as a top-level target (`parent_id = NULL`).
- **Importing your own redacted export back into the same install:** If a `.rs0n` file has `[REDACTED-...]` marks in place of tokens, cookies, or passwords, re-importing it does **not** overwrite existing real credentials already stored in your database.
- **Duplicates:** Matching target IDs and existing records are merged safely without duplicating scope targets or corrupting tables outside the strict import allowlist.

## Check that it worked

- The import dialog shows a summary of loaded targets and rows with zero errors.
- Open the target switcher to select the imported target and browse its scans, subdomains, live servers, and notes.

## If something goes wrong

- **`Invalid file type`:** Make sure the file ends in `.rs0n` (not `.zip` or `.dump`). To restore a PostgreSQL `.dump` file, see [Restore a backup](../run/restore-a-backup.md).
- **`This export file is incomplete`:** The export or a download of the file broke off. Nothing was imported. Export or download it again, then import the new file.
- **`File is too large`:** Files over 2 GB are rejected. Export targets in smaller batches if needed.
- **URL import blocked:** Private IPs, localhost URLs, and non-HTTP(S) schemes are refused by SSRF protection. Download the file and upload it locally instead.

## Related pages

- [Export your data](./export-your-data.md)
- [Move to another computer](./move-to-another-computer.md)
- [Files it reads and writes](../reference/files-it-reads-and-writes.md)
- [Restore a backup](../run/restore-a-backup.md)
