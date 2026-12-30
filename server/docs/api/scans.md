---
title: Scans
type: api
summary: Start, watch and stop scans.
---

## Endpoints

<!-- generated:endpoints -->
Total endpoints in this group: **8** (from 835 registered API bindings).

| Method | Path | Who may call it |
| --- | --- | --- |
| `GET` | `/api/activity` | Signed-in user (api:read) |
| `GET` | `/api/activity/history` | Signed-in user (api:read) |
| `GET` | `/api/scan-hosts/{tool}/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `DELETE` | `/api/scans/{tool}/{scan_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/scans/{tool}/{scan_id}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/scans/{tool}/{scan_id}/state` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/tool-preferences/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/tool-preferences/{scope_target_id}` | Target editor, owner, or admin (api:write) |
<!-- /generated -->

## Fields

| Field | Value | Meaning |
| --- | --- | --- |
| `tool` | Scan kind key (e.g. `subfinder`, `httpx`, `nuclei`) | Identifies the scanner table and runner. |
| `scan_id` | UUID | Returned when a scan starts; used to poll status or cancel. |

## Examples

```tabs:lang
=== cURL
curl http://localhost/api/activity \
  -H "Authorization: Bearer $ARS0N_TOKEN"
=== Python
import os, requests

r = requests.get(
    "http://localhost/api/activity",
    headers={"Authorization": "Bearer " + os.environ["ARS0N_TOKEN"]},
)
print(r.status_code, r.json())
=== JavaScript
const r = await fetch("http://localhost/api/activity", {
  headers: { Authorization: `Bearer ${process.env.ARS0N_TOKEN}` },
});
console.log(r.status, await r.json());
```

## Errors

- `400 Bad Request`: invalid field or path parameter.
- `401 Unauthorized`: missing, expired, or revoked session cookie or Bearer token.
- `403 Forbidden`: insufficient token scope (`api:read` vs `api:write`) or target access role.
- `404 Not Found`: target or resource ID does not exist or is not visible to your account.

See [Answers and errors](./answers-and-errors.md) for the complete status code table.
