---
title: Fuzzing
type: api
summary: Wordlists, runs and results.
---

## Endpoints

<!-- generated:endpoints -->
Total endpoints in this group: **30** (from 801 registered API bindings).

| Method | Path | Who may call it |
| --- | --- | --- |
| `GET` | `/api/ffuf-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/ffuf-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/ffuf-url/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/ffuf-url/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/ffuf-wordlists` | Signed-in user (api:read) |
| `POST` | `/api/ffuf-wordlists/upload` | Admin only |
| `DELETE` | `/api/ffuf-wordlists/{wordlist_id}` | Admin only |
| `POST` | `/api/fuzz/findings/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/fuzz/findings/{finding_id}` | Target viewer, editor, owner, or admin (api:read) |
| `DELETE` | `/api/fuzz/flow/{flow_id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/fuzz/flow/{flow_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/fuzz/option-reference` | Signed-in user (api:read) |
| `GET` | `/api/fuzz/runs/{run_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/fuzz/runs/{run_id}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/fuzz/seed/{endpoint_id}` | Target viewer, editor, owner, or admin (api:read) |
| `DELETE` | `/api/fuzz/steps/{step_id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/fuzz/steps/{step_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/fuzz/steps/{step_id}/preview` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/fuzz/triage-states` | Signed-in user (api:read) |
| `GET` | `/api/fuzz/{scope_target_id}/endpoints` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/fuzz/{scope_target_id}/findings` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/fuzz/{scope_target_id}/flow` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/fuzz/{scope_target_id}/flows` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/fuzz/{scope_target_id}/flows` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/fuzz/{scope_target_id}/latest-run` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/fuzz/{scope_target_id}/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/fuzz/{scope_target_id}/settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/fuzz/{scope_target_id}/settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/fuzz/{scope_target_id}/steps` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/fuzz/{scope_target_id}/steps/reorder` | Target editor, owner, or admin (api:write) |
<!-- /generated -->

## Fields

All JSON request and response bodies use UTF-8 `application/json`. Create a token under **Account security**, **API tokens** with `api:read` for GET routes or `api:write` for mutating routes.

## Examples

Pass your token in `Authorization: Bearer $ARS0N_TOKEN`. See [Get a token and make a call](./get-a-token-and-make-a-call.md) for cURL, Python, and JavaScript templates.

## Errors

- `400 Bad Request`: invalid field or path parameter.
- `401 Unauthorized`: missing, expired, or revoked session cookie or Bearer token.
- `403 Forbidden`: insufficient token scope (`api:read` vs `api:write`) or target access role.
- `404 Not Found`: target or resource ID does not exist or is not visible to your account.

See [Answers and errors](./answers-and-errors.md) for the complete status code table.
