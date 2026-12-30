---
title: Request flows and replay
type: api
summary: Read, change and send requests again.
---

## Endpoints

<!-- generated:endpoints -->
Total endpoints in this group: **54** (from 816 registered API bindings).

| Method | Path | Who may call it |
| --- | --- | --- |
| `POST` | `/api/burpsuite/populate` | Admin only |
| `GET` | `/api/flow-config/{scope_target_id}/detection` | Target viewer, editor, owner, or admin (api:read) |
| `PUT` | `/api/flow-config/{scope_target_id}/detection` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/flow-config/{scope_target_id}/endpoints` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/flow-config/{scope_target_id}/endpoints/selection` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/flow-config/{scope_target_id}/endpoints/summary` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/flow-config/{scope_target_id}/engagement` | Target viewer, editor, owner, or admin (api:read) |
| `PUT` | `/api/flow-config/{scope_target_id}/engagement` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/flow-config/{scope_target_id}/engagement/{field}` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/flow-detection/exclusions/{id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/flow-detection/{scope_target_id}/cancel` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/flow-detection/{scope_target_id}/dry-run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/flow-detection/{scope_target_id}/exclusions` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/flow-detection/{scope_target_id}/exclusions` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/flow-detection/{scope_target_id}/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/flow-detection/{scope_target_id}/status` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/flow-metrics/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/flow-threat-links/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/flow-threat-links/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/replay-request/capture/{id}/raw` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/replay-request/flow/{flow_id}` | Target viewer, editor, owner, or admin (api:read) |
| `DELETE` | `/api/replay-request/flow/{flow_id}/name` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/replay-request/flow/{flow_id}/name` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/replay-request/flow/{flow_id}/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/replay-request/flow/{flow_id}/run/{run_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/replay-request/flow/{flow_id}/run/{run_id}/cancel` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/replay-request/send` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/replay-request/versions/{id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/replay-request/versions/{id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/replay-request/versions/{id}/response` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/replay-request/versions/{id}/send` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/replay-request/{scope_target_id}/captures` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/replay-request/{scope_target_id}/flows` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/replay-request/{scope_target_id}/variant-meta` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/replay-request/{scope_target_id}/variant-meta` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/replay-request/{scope_target_id}/variants` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/replay-request/{scope_target_id}/versions` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/replay-request/{scope_target_id}/versions` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/request-flow-builder/flow/{flow_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/request-flow-builder/flow/{flow_id}` | Target viewer, editor, owner, or admin (api:read) |
| `PUT` | `/api/request-flow-builder/flow/{flow_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/request-flow-builder/flow/{flow_id}/preview` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/request-flow-builder/flow/{flow_id}/replay` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/request-flow-builder/flow/{flow_id}/runs` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/request-flow-builder/flow/{flow_id}/steps` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/request-flow-builder/flow/{flow_id}/steps/order` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/request-flow-builder/steps/{step_id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/request-flow-builder/steps/{step_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/request-flow-builder/steps/{step_id}/move` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/request-flow-builder/steps/{step_id}/replay` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/request-flow-builder/{scope_target_id}/flows` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/request-flow-builder/{scope_target_id}/flows` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/request-flow-builder/{scope_target_id}/from-captures` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/request-flow-builder/{scope_target_id}/from-flow` | Target editor, owner, or admin (api:write) |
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
