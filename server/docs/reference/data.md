---
title: Data
type: reference
summary: Export, import and storage.
---

## The list

<!-- generated:data-settings -->
| Endpoint | Method | Access | Purpose |
| --- | --- | --- | --- |
| `/api/api/database-export` | `POST` | Admin only | Export or import portable `.rs0n` bundles (admin only). |
| `/api/api/database-import` | `POST` | Admin only | Export or import portable `.rs0n` bundles (admin only). |
| `/api/api/database-import-base64` | `POST` | Admin only | Export or import portable `.rs0n` bundles (admin only). |
| `/api/api/database-import-url` | `POST` | Admin only | Export or import portable `.rs0n` bundles (admin only). |
<!-- /generated -->

## Notes

Only admins can export or import full `.rs0n` database bundles. Exports leave out secrets by default unless explicitly opted in during export.

## Related pages

- [Export your data](../guides/export-your-data.md)
- [Import a .rs0n file](../guides/import-a-rs0n-file.md)
- [Back up](../run/back-up.md)
