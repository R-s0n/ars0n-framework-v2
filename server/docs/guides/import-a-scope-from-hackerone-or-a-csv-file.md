---
title: Import a scope from HackerOne or a CSV file
type: how-to
summary: Bring a whole program in at once.
---

## Before you start

- Sign in to Ars0n Framework v2.
- For **HackerOne API import**, add your HackerOne API username and token under **Settings > Integrations** (or **Settings > API keys**). See [Integrations](../reference/integrations.md).
- For **CSV import**, download the program's scope CSV file from HackerOne or prepare a CSV listing asset identifiers and asset types.

## Steps

### Import directly from HackerOne

1. Open **Scope targets** (or click the **Import** action on the target management toolbar).
2. Choose **HackerOne** and enter the program handle (for example `northwind`).
3. Review the fetched structured scope items. Only wildcards and URLs that are eligible for submission are offered.
4. Select the scope items you want to create and confirm the import.

### Import from a CSV file

1. Download the scope CSV from your bug bounty platform (for example HackerOne's **Download CSV** button on the program policy page).
2. Open **Scope targets** and choose **Import CSV** (or **HackerOne CSV**).
3. Select the `.csv` file from your computer.
4. Review the targets (`Wildcard` for `*.northwind.example`, `URL` for `https://app.northwind.example`). **Not imported** lists the rows that are left out and why, for example because they are not eligible for submission.
5. Click **Import** to create the selected targets.

Rows that are out of scope are listed, not blocked. When a wildcard you import still covers such a host, its scans can reach that host. The review warns about this. Leave the wildcard out, or import only the single hosts that are in scope. If the file has no `eligible_for_submission` column, every row is offered and the review says so.

> [!NOTE]
> **Looking to load an existing `.rs0n` scan archive instead?** Use **Settings > Data** (or **Import Scan Data**) to upload a `.rs0n` file or pull a raw `.rs0n` URL. See [Import a .rs0n file](./import-a-rs0n-file.md).

## Check that it worked

- Open the target switcher dropdown in the top bar. Each imported wildcard or URL appears in the list.

## If something goes wrong

- **HackerOne returns `401` or `403`:** Verify your HackerOne API identifier and token under **Settings > Integrations** and confirm your account has access to the program (especially for private programs).
- **CSV rows not imported:** The review gives the reason for each row. Asset types such as mobile apps, hardware, or source code cannot be scanned here.
- **Duplicate targets:** Existing targets with the same type and scope value are reused instead of duplicated.

## Related pages

- [Start from a HackerOne program](../tutorials/start-from-a-hackerone-program.md)
- [Add a scope target](./add-a-scope-target.md)
- [Set scope rules](./set-scope-rules.md)
- [Import a .rs0n file](./import-a-rs0n-file.md)
