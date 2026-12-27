---
title: Export your data
type: how-to
summary: What a .rs0n file holds, and what it leaves out.
---

## Before you start

- Exporting database archives (`/api/database-export`) or CSV target bundles (`/api/export-data`) requires the **`admin`** role.
- Choose the format you need:
  - **`.rs0n` database file (`rs0n-export-<timestamp>.rs0n`):** Portable compressed archive for backing up targets, sharing lab datasets, or moving targets to another Ars0n Framework v2 install.
  - **CSV bundle (`ars0n-csv-export-<timestamp>.zip`):** Spreadsheet-friendly ZIP of subdomains, live servers, endpoints, and findings (with an optional **Curated only** filter).

## Steps

1. Click **Settings** in the top bar, open the **Data** tab, and click **Export data**.
2. Choose **`.rs0n`** or **CSV** at the top of the **Export data** window.
3. Check the scope targets you want to include in the picker table.
4. Configure format options:
   - **For `.rs0n`:** Leave **Include saved tokens and passwords** off (the default) so passwords, session cookies, Bearer tokens, API keys and one-time codes are replaced with a mark such as `[REDACTED-1a2b3c4d5e]`. Turn it on **only** if you are creating a private archive for yourself and will store the file securely.
   - **For CSV:** Optionally check **Curated only** to export filtered, high-signal tables. Secrets are always replaced in a CSV bundle.
5. Click **Export**. The server streams the export directly to your browser download folder.

### What a `.rs0n` file holds vs. what it leaves out

| Category | Included in `.rs0n`? | Notes |
| --- | --- | --- |
| Selected scope targets, parent-child links (`parent_id`), and workflow assignments | **Yes** | Preserves Company -> Wildcard -> URL nesting on re-import. |
| Scans, subdomains, live servers, screenshots, metadata, endpoints, attack vectors, request flows, notes, goals, and threat models | **Yes** | Streamed efficiently with constant server memory. |
| Saved target tokens, cookies, and login passwords | **Replaced by default** | Replaced with a mark unless you switch **Include saved tokens and passwords** on. |
| The same secrets inside recorded requests, responses, flow steps, scan results, and notes | **Replaced by default** | Found by field name (password, token, secret, API key, one-time code) and by value, for every secret this install has saved. |
| Other private data in recorded responses, such as names, e-mail addresses, and order numbers | **Yes** | The export cannot tell it apart from a finding. Look through the file before you share it. |
| Global API keys (`api_keys`, `ai_api_keys`), OOB webhook secrets, Master KEK, user accounts, passwords, and audit logs | **Never included** | Instance secrets and user accounts stay strictly out of `.rs0n` files. |

### Get a file that an assistant exported

An assistant with the `mcp:secrets` scope can export too. Its file is inside the `mcp-server` container. Run the `copy_command` from its answer on the computer that runs Docker, for example:

```bash
docker cp "ars0n-framework-v2-mcp-server-1:/app/exports/my-export.zip" .
```

The file lands in the folder you are in.

## Check that it worked

- A `.rs0n` or `.zip` file downloads to your computer and a success toast confirms how many targets were exported.
- A `.rs0n` file ends with a mark that says how many rows it has of each table. The import checks it, so a file that broke off is never taken for a whole one.
- If you exported a `.rs0n` file to share with others, keep **Include saved tokens and passwords** off, then open the file and look through it. A secret under an unusual name that was never saved in this install can still be in a recorded response. A password of five characters or fewer is only replaced in fields that are named like a password, not in the middle of a text.

The same secret gets the same mark everywhere in one file, so you can still see where a token was reused. The marks change with every export and cannot be turned back into the secret.

## If something goes wrong

- **`403 admin_required`:** Ask an instance `admin` to run the export.
- **The download broke off:** Nothing was saved. Try again. If it happens again, look for `Failed while streaming database export` in the log of the `api` container. If your browser kept a partial file, delete it.
- **Need a full instance backup including user accounts and encrypted API keys:** Use PostgreSQL `pg_dump` plus your Master KEK backup instead of `.rs0n`. See [Back up](../run/back-up.md).

## Related pages

- [Import a .rs0n file](./import-a-rs0n-file.md)
- [Move to another computer](./move-to-another-computer.md)
- [Back up](../run/back-up.md)
- [Files it reads and writes](../reference/files-it-reads-and-writes.md)
