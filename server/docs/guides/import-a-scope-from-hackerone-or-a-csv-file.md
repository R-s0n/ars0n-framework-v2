---
title: Import a scope from HackerOne or a CSV file
type: how-to
summary: Bring a whole program in at once.
---

## Before you start

- Sign in to Ars0n Framework v2.
- For **HackerOne API import**, have your HackerOne API username and token ready. You type them in the import window as `username:token`.
- For **CSV import**, download the program's scope CSV file from HackerOne or prepare a CSV listing asset identifiers and asset types.

## Steps

### Import directly from HackerOne

1. Open **Scope targets** and click **Import**.
2. Choose **Connect HackerOne**, verify your API key, and enter the program handle (for example `northwind`).
3. Review the targets. Only wildcards and URLs that are eligible for submission are offered. **Not imported** lists the rest, with the scope rules that keep scans away from it.
4. Select the targets you want and click **Import**.

### Import from a CSV file

1. Download the scope CSV from your bug bounty platform (for example HackerOne's **Download CSV** button on the program policy page).
2. Open **Scope targets**, click **Import**, and choose **Upload CSV**.
3. Select the `.csv` file from your computer.
4. Review the targets (`Wildcard` for `*.northwind.example`, `URL` for `https://app.northwind.example`). **Not imported** lists the rows that are left out and why, for example because they are not eligible for submission.
5. Click **Import** to create the selected targets.

### What an imported URL covers

A URL such as `https://app.northwind.example` becomes a target for that one host. If the program lists the whole domain, import the wildcard `*.northwind.example` as well, or turn on **Include the whole domain** under **Scope rules** of the URL target. Other hosts come in when you open a page there while recording, or allow them. See [What a URL target covers](./set-scope-rules.md#what-a-url-target-covers).

### What happens to rows that are out of scope

They never become a target. The import saves a deny rule for such a host on every target of the same domain, also on a URL target that does not reach it yet. The host then stays out when you open or allow others later. The review shows the rules before you import. You find the rules later under **Scope rules** in the menu of the target. See [Set scope rules](./set-scope-rules.md).

Some rows cannot become a rule, for example a sentence or an address range. The review says so. Read them, and keep away from what they name yourself.

A wildcard such as `*.northwind.*` is offered with a few common endings. These are guesses, so they are not selected. Pick only those that belong to the program.

If the file has no `eligible_for_submission` column, every row is offered and the review says so.

> [!NOTE]
> **Looking to load an existing `.rs0n` scan archive instead?** Use **Import database** under **Settings**, **Data** to upload a `.rs0n` file or pull a raw `.rs0n` URL. See [Import a .rs0n file](./import-a-rs0n-file.md).

## Check that it worked

- Open the target switcher dropdown in the top bar. Each imported wildcard or URL appears in the list.

## If something goes wrong

- **HackerOne returns `401` or `403`:** Test the key again in the import window and confirm your account has access to the program (especially for private programs).
- **Some scope rules were not saved:** The result names them. Add them under **Scope rules** in the menu of the target before you scan it.
- **CSV rows not imported:** The review gives the reason for each row. Asset types such as mobile apps, hardware, or source code cannot be scanned here.
- **Duplicate targets:** Existing targets with the same type and scope value are reused instead of duplicated.

## Related pages

- [Start from a HackerOne program](../tutorials/start-from-a-hackerone-program.md)
- [Add a scope target](./add-a-scope-target.md)
- [Set scope rules](./set-scope-rules.md)
- [Import a .rs0n file](./import-a-rs0n-file.md)
