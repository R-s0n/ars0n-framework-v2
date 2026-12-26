---
title: Read, filter and export results
type: how-to
summary: Tables, filters, copies and files.
---

## Before you start

- Complete at least one scan on an active Company, Wildcard, or URL target so the tool card displays a **Results** button with a count.

## Steps

### 1. Open a results window

1. Go to the step containing the completed tool and click **Results** on the tool card.
2. Most results windows use a unified filterable table with column sorting, quick text search, status or severity chips, and a detail drawer when you click a row.

### 2. Filter and sort down to what matters

- **Search box:** Narrow rows by hostname, URL path, parameter name, HTTP status code, technology, or template ID.
- **Filter chips and dropdowns:** Slice by HTTP status (`200`, `301`, `401`, `403`, `500`), severity (`critical`, `high`, `medium`), source tool, or evidence strength.
- **Column headers:** Click any sortable column header (such as status code, content length, ROI score, or timestamp) to sort ascending or descending.
- **Row detail drawer:** Click a row to inspect full headers, request/response snippets, raw scanner output, or linked metadata without leaving the table.

### 3. Copy or send rows to your next tool

- **Copy:** Use row copy buttons or bulk **Copy URLs / domains** actions to put clean newline-separated values onto your clipboard.
- **Send to Burp:** From live server and endpoint tables, send selected URLs straight to the **Tools** page (**Burp URL Populator**) to load them into your local Burp Suite site map. See [Send URLs or an API file to Burp](./send-urls-or-an-api-file-to-burp.md).
- **Promote to child workflow:** In Company and Wildcard consolidation/decision steps, promote selected domains or live servers into child Wildcard or URL targets.

### 4. Export to CSV or `.rs0n`

- For per-table copies, use the table's copy or download controls.
- For full target exports (CSV zip bundle or portable `.rs0n` database archive), open **Settings > Data** and click **Export data** (`admin` role required). See [Export your data](./export-your-data.md).

## Check that it worked

- Filtered counts update immediately as you type or toggle chips.
- Opening a results modal for the first time also marks the **Read the results** step complete in the **Docs** home Get started checklist.

## If something goes wrong

- **Table shows 0 rows even though a scan succeeded:** Clear active search text and filter chips, or check the **History** selector inside the modal to make sure you are looking at the latest completed scan rather than an empty earlier run.

## Related pages

- [Sort findings](./sort-findings.md)
- [Export your data](./export-your-data.md)
- [Send URLs or an API file to Burp](./send-urls-or-an-api-file-to-burp.md)
- [Take notes](./take-notes.md)
