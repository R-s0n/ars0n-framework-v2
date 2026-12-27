---
title: Logins and sessions
type: api
summary: Auth flows, tokens and session keepers.
---

## Endpoints

<!-- generated:endpoints -->
Total endpoints in this group: **26** (from 801 registered API bindings).

| Method | Path | Who may call it |
| --- | --- | --- |
| `GET` | `/api/session-keepers/target/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/session-keepers/target/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/session-keepers/{id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/session-keepers/{id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/session-keepers/{id}/adopt-cookies` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/session-keepers/{id}/credentials` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/session-keepers/{id}/login-config` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/session-keepers/{id}/start` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/session-keepers/{id}/stop` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/session-refresh-runs/{run_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/session-refresh-runs/{run_id}/cancel` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/session-refresh-runs/{run_id}/input` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/session-tokens/target/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/session-tokens/target/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/session-tokens/target/{scope_target_id}/capture-oauth` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/session-tokens/target/{scope_target_id}/investigate` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/session-tokens/target/{scope_target_id}/investigate` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/session-tokens/target/{scope_target_id}/parse` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/session-tokens/{id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/session-tokens/{id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/session-tokens/{id}/activate` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/session-tokens/{id}/events` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/session-tokens/{id}/prove-refresh` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/session-tokens/{id}/refresh` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/session-tokens/{id}/refresh-recapture` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/session-tokens/{id}/validate` | Target editor, owner, or admin (api:write) |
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
