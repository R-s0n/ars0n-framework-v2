---
title: Users and sign-in
type: api
summary: Accounts, invites and tokens.
---

## Endpoints

<!-- generated:endpoints -->
Total endpoints in this group: **85** (from 816 registered API bindings).

| Method | Path | Who may call it |
| --- | --- | --- |
| `DELETE` | `/api/auth-flows/flow/{flow_id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/auth-flows/flow/{flow_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/auth-flows/flow/{flow_id}/refresh-classification` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/auth-flows/flow/{flow_id}/replay` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/auth-flows/flow/{flow_id}/steps` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/auth-flows/flow/{flow_id}/steps` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/auth-flows/steps/{step_id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/auth-flows/steps/{step_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/auth-flows/steps/{step_id}/replay` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/auth-flows/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/auth-flows/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/auth-flows/{scope_target_id}/from-captures` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/auth-flows/{scope_target_id}/refresh-from-captures` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/auth-recording/active/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/auth-recording/capture` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/auth-recording/heartbeat` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/auth-recording/start` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/auth-recording/stop` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/auth-recording/target/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `DELETE` | `/api/auth-recording/{recording_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/auth-recording/{recording_id}/import` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/auth-recording/{recording_id}/requests` | Target viewer, editor, owner, or admin (api:read) |
| `PATCH` | `/api/auth-recording/{recording_id}/requests` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/auth/accept-invite` | Public (no sign-in required) |
| `POST` | `/api/auth/extension/exchange` | Public (no sign-in required) |
| `POST` | `/api/auth/extension/pair-code` | Signed-in user, from a browser only |
| `POST` | `/api/auth/login` | Public (no sign-in required) |
| `POST` | `/api/auth/logout` | Signed-in user (api:write) |
| `POST` | `/api/auth/mfa/enroll` | Signed-in user, from a browser only |
| `POST` | `/api/auth/mfa/recovery-codes` | Signed-in user, from a browser only |
| `POST` | `/api/auth/mfa/verify` | Signed-in user, from a browser only |
| `POST` | `/api/auth/password` | Signed-in user, from a browser only |
| `GET` | `/api/auth/sessions` | Signed-in user, from a browser only |
| `DELETE` | `/api/auth/sessions/{id}` | Signed-in user, from a browser only |
| `POST` | `/api/auth/setup` | Public (no sign-in required) |
| `GET` | `/api/auth/status` | Public (no sign-in required) |
| `GET` | `/api/auth/tokens` | Signed-in user, from a browser only |
| `POST` | `/api/auth/tokens` | Signed-in user, from a browser only |
| `DELETE` | `/api/auth/tokens/{id}` | Signed-in user, from a browser only |
| `GET` | `/api/auth/webauthn/credentials` | Signed-in user, from a browser only |
| `DELETE` | `/api/auth/webauthn/credentials/{id}` | Signed-in user, from a browser only |
| `POST` | `/api/auth/webauthn/login/begin` | Public (no sign-in required) |
| `POST` | `/api/auth/webauthn/login/finish` | Public (no sign-in required) |
| `POST` | `/api/auth/webauthn/register/begin` | Signed-in user, from a browser only |
| `POST` | `/api/auth/webauthn/register/finish` | Signed-in user, from a browser only |
| `DELETE` | `/api/authz/client-identifiers/id/{id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/authz/client-identifiers/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/authz/client-identifiers/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/authz/client-identifiers/{scope_target_id}/auto-detect` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/authz/dac/level/{id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/authz/dac/level/{id}` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/authz/dac/object/{id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/authz/dac/object/{id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/authz/dac/object/{id}/levels` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/authz/dac/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/authz/dac/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/authz/identity-patterns/id/{id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/authz/identity-patterns/id/{id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/authz/identity-patterns/id/{id}/replay` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/authz/identity-patterns/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/authz/identity-patterns/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/authz/policy/entity/{id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/authz/policy/entity/{id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/authz/policy/entity/{id}/instances` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/authz/policy/entity/{id}/permissions` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/authz/policy/instance/{id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/authz/policy/instance/{id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/authz/policy/instance/{id}/settings` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/authz/policy/permission/{id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/authz/policy/permission/{id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/authz/policy/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/authz/policy/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/authz/rbac/action/{id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/authz/rbac/action/{id}` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/authz/rbac/role/{id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/authz/rbac/role/{id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/authz/rbac/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/authz/rbac/{scope_target_id}/actions` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/authz/rbac/{scope_target_id}/matrix` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/authz/rbac/{scope_target_id}/roles` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/authz/summary/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/healthz` | Public (no sign-in required) |
| `GET` | `/api/readyz` | Public (no sign-in required) |
| `GET` | `/api/users/collaborators` | Signed-in user (api:read) |
| `GET` | `/api/version` | Public (no sign-in required) |
<!-- /generated -->

## Fields

All JSON request and response bodies use UTF-8 `application/json`. Create a token under **Account security**, **API tokens** with `api:read` for GET routes or `api:write` for mutating routes.

Routes that manage your own account (password, two-factor, passkeys, tokens, sessions and extension pairing), and the two routes that reset another user's password or two-factor, work only from a signed-in browser. A token gets `403 session_required`, so a leaked token cannot be used to make a stronger one.

## Examples

Pass your token in `Authorization: Bearer $ARS0N_TOKEN`. See [Get a token and make a call](./get-a-token-and-make-a-call.md) for cURL, Python, and JavaScript templates.

## Errors

- `400 Bad Request`: invalid field or path parameter.
- `401 Unauthorized`: missing, expired, or revoked session cookie or Bearer token.
- `403 Forbidden`: insufficient token scope (`api:read` vs `api:write`) or target access role.
- `404 Not Found`: target or resource ID does not exist or is not visible to your account.

See [Answers and errors](./answers-and-errors.md) for the complete status code table.
