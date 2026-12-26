---
title: Use your own wordlists
type: how-to
summary: Add, choose and reuse lists.
---

## Before you start

- Uploading or deleting shared wordlists through the API (`/ffuf-wordlists/upload`, `/ffuf-wordlists/{wordlist_id}`) requires the **`admin`** role. Any signed-in user with edit access to a target can choose from available wordlists when configuring scans.
- On a Linux VPS install, make sure the host `./wordlists` directory is owned by UID `1000:1000` (`chown -R 1000:1000 ./wordlists`) so the non-root `api` container can write uploaded lists.
- Scanner containers mount `./wordlists` **read-only** (`ro`), so a scanner can never tamper with your wordlist files.

## Steps

### 1. Upload a custom wordlist in the app

1. Open a URL target and go to **Hidden vectors: brute force** (**FFUF** card).
2. Click **Configure** on the **FFUF** card (or open **Wordlists** inside the FFUF configuration sheet).
3. Click **Upload wordlist**, pick a plain-text newline-separated `.txt` file from your computer (for example `northwind-api-paths.txt`), and save.
4. Ars0n Framework stores the list under `./wordlists` and makes it available to FFUF and supported container tools immediately.

### 2. Add large wordlists directly on disk (optional)

If you maintain a large SecLists or Assetnote collection on your machine:

1. Copy your `.txt` wordlist files into the `./wordlists` directory inside your `ars0n-framework-v2` checkout.
2. On Linux, confirm file permissions allow UID `1000` to read them.
3. Reopen the wordlist picker in the UI to select the new list.

### 3. Reuse a wordlist across runs

- In **FFUF Settings**, pick your preferred default wordlist once for the active URL target so every FFUF step on that target reuses it automatically unless overridden.
- For Wildcard subdomain brute forcing, **CeWL** builds a custom target-specific wordlist from live pages, which **ShuffleDNS** can combine with built-in subdomain lists in [Brute force](../workflows/wildcard/brute-force.md).

## Check that it worked

- Your uploaded wordlist appears in the wordlist dropdown with its line count.
- Running a small FFUF scan with that list completes cleanly and reports the exact wordlist in its run details.

## If something goes wrong

- **Upload returns `403 admin_required`:** Only `admin` accounts can upload or delete global wordlists. Ask an admin to upload the list.
- **Upload fails with permission denied on Linux:** Run `chown -R 1000:1000 ./wordlists` on the host and retry.
- **Custom wordlists during updates:** `update.sh` and `update.ps1` back up local changes in `./wordlists` automatically. Keep a separate copy in your backups as well.

## Related pages

- [FFUF](../tools/ffuf.md)
- [CeWL](../tools/cewl.md)
- [ShuffleDNS](../tools/shuffledns.md)
- [Back up](../run/back-up.md)
