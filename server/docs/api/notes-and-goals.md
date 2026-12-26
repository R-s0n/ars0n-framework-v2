---
title: Notes and goals
type: api
summary: Notes, goals and findings.
---

## Endpoints

<!-- generated:endpoints -->
Total endpoints in this group: **26** (from 801 registered API bindings).

| Method | Path | Who may call it |
| --- | --- | --- |
| `GET` | `/api/attack-vector-model` | Signed-in user (api:read) |
| `GET` | `/api/docs` | Signed-in user (api:read) |
| `GET` | `/api/docs/file` | Signed-in user (api:read) |
| `GET` | `/api/docs/image` | Signed-in user (api:read) |
| `GET` | `/api/docs/search` | Signed-in user (api:read) |
| `POST` | `/api/goals` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/goals/{goal_id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/goals/{goal_id}` | Target editor, owner, or admin (api:write) |
| `PATCH` | `/api/goals/{goal_id}/activate` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/goals/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/goals/{scope_target_id}/coverage` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/knowledge-base` | Signed-in user (api:read) |
| `GET` | `/api/knowledge-base/file` | Signed-in user (api:read) |
| `GET` | `/api/knowledge-base/search` | Signed-in user (api:read) |
| `GET` | `/api/methodology` | Signed-in user (api:read) |
| `GET` | `/api/methodology/{scope_target_id}/advice` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/methodology/{step}` | Signed-in user (api:read) |
| `POST` | `/api/notes` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/notes/{note_id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/notes/{note_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/notes/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/roles` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/roles/{id}` | Target editor, owner, or admin (api:write) |
| `PATCH` | `/api/roles/{id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/roles/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/tool-guidance` | Signed-in user (api:read) |
<!-- /generated -->

## Fields

| Field | Value | Meaning |
| --- | --- | --- |
| `scope_target_id` | UUID | Target associated with the note or hunt goal. |
| `content` | Markdown text | Note body or goal objective. |

## Examples

```tabs:lang
=== cURL
curl http://localhost/api/docs \
  -H "Authorization: Bearer $ARS0N_TOKEN"
=== Python
import os, requests

r = requests.get(
    "http://localhost/api/docs",
    headers={"Authorization": "Bearer " + os.environ["ARS0N_TOKEN"]},
)
print(r.status_code, r.json()["total_pages"])
=== JavaScript
const r = await fetch("http://localhost/api/docs", {
  headers: { Authorization: `Bearer ${process.env.ARS0N_TOKEN}` },
});
console.log(r.status, (await r.json()).total_pages);
```

## Errors

- `400 Bad Request`: invalid field or path parameter.
- `401 Unauthorized`: missing, expired, or revoked session cookie or Bearer token.
- `403 Forbidden`: insufficient token scope (`api:read` vs `api:write`) or target access role.
- `404 Not Found`: target or resource ID does not exist or is not visible to your account.

See [Answers and errors](./answers-and-errors.md) for the complete status code table.
