---
title: Threat model
type: api
summary: Questions, mechanisms, objects and threats.
---

## Endpoints

<!-- generated:endpoints -->
Total endpoints in this group: **13** (from 801 registered API bindings).

| Method | Path | Who may call it |
| --- | --- | --- |
| `DELETE` | `/api/application-questions/answers/{answer_id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/application-questions/answers/{answer_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/application-questions/{scope_target_id}/answers` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/application-questions/{scope_target_id}/answers` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/mechanisms/examples/{example_id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/mechanisms/examples/{example_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/mechanisms/{scope_target_id}/examples` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/mechanisms/{scope_target_id}/examples` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/threat-model/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/threat-model/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/threat-model/{threat_id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/threat-model/{threat_id}` | Target editor, owner, or admin (api:write) |
| `PATCH` | `/api/threat-model/{threat_id}/test-status` | Target editor, owner, or admin (api:write) |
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
