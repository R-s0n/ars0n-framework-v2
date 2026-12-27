---
title: Answers and errors
type: reference
summary: Status codes, error texts and limits.
---

## The list

Every route in the Go API passes through explicit fail-closed authentication, scope, and per-target RBAC checks (`server/routePolicy.go`). Errors from the security and validation middleware return structured JSON:

```json
{
  "error": "insufficient_scope",
  "message": "API token requires api:write scope"
}
```

### Standard HTTP status codes and error codes

| HTTP status | Error code | Why it happens | What to do |
| --- | --- | --- | --- |
| `200` / `201` / `204` | - | Request succeeded (`201` on creation, `204` when no body is returned). | Parse the JSON body when present. |
| `400` | `target_required` | The body does not say which target the call is for. | Send the target's `scope_target_id`. |
| `400` | `invalid_body`, `unknown_tool`, validation error | Malformed JSON, missing required field, invalid target format, unsupported planned target type, or unrecognized scanner name. | Fix the request payload and retry. |
| `401` | `unauthorized` | Missing, invalid, expired, or revoked session cookie or Bearer token. | Sign in again or mint a fresh token under **Account & Security**. |
| `403` | `csrf_failed` | Browser cookie mutation missing a matching `X-CSRF-Token` header or sent from a disallowed `Origin`. | Send `X-CSRF-Token` matching the `ars0n_csrf` cookie, or use a Bearer API token for scripts. |
| `403` | `insufficient_scope` | Token lacks `api:read`, `api:write`, `mcp:read`, `mcp:hunt`, `mcp:secrets`, or extension scope for that route. | Mint a token with the required scope. |
| `403` | `session_required` | A token called a route that manages an account, such as passwords, passkeys or tokens. | Do this in the browser, under **Account security**. |
| `403` | `admin_required` | Route requires instance role `admin` (users, invites, global API keys, wordlists, OOB webhooks, DB export/import, Burp populate). | Run the call as an `admin` account. |
| `403` | `target_access_denied` | User lacks `viewer`, `editor`, or `owner` access on a `restricted` scope target. | Ask the target `owner` or an `admin` to grant access. |
| `403` | `unclassified_route` | Route has no explicit RBAC policy and failed closed. | Report as a bug if you hit this on a documented route. |
| `404` | `not_found` | Path does not exist, or the referenced target, scan, flow, or note ID was not found. | Verify the URL path (including the `/api` prefix through `nginx`/`caddy`) and UUID. |
| `404` | `target_not_found` | No target has the domain, company name or URL in the body. | Add it as a target first, or check the spelling. |
| `409` | `target_ambiguous` | Several targets have the same name and you cannot use all of them. | For a Wildcard target, send its `scope_target_id` too. Otherwise ask an admin for access. |
| `413` | Request entity too large | Payload exceeded edge body limits (`10 MB` default on Caddy; `2048 MB` solely for admin `.rs0n` bundle uploads). | Reduce request size or split exports. |
| `429` | Rate limited | Auth or edge rate limit exceeded. | Back off and retry after the reset window. |
| `500` / `502` / `503` | Server error | Database starting up, `docker-broker` unreachable, or unexpected server error. | Wait 15 to 30 seconds after startup and check `docker logs ars0n-framework-v2-api-1`. |

## Notes

- **URL prefix:** When calling through `nginx` (`http://localhost`) or Caddy (`https://your-domain.example`), prefix Go API routes with `/api` (for example `/api/scopetarget/read`). Inside `control-net`, `api` listens on port `8443` without the `/api` prefix.
- **Public routes (no auth required):** Only `/health`, `/healthz`, `/readyz`, `/version`, `/auth/status`, `/auth/setup`, `/auth/login`, `/auth/accept-invite`, `/auth/extension/exchange`, and WebAuthn login begin/finish routes are public. Every other route fails closed with `401`.
- **Legacy mutating `GET` routes:** A few legacy consolidation triggers use `GET` but are explicitly marked `Write: true` in `routePolicy.go`, so they still require `api:write` / `mcp:hunt` and edit permission on the target.

## Related pages

- [Get a token and make a call](./get-a-token-and-make-a-call.md)
- [Targets](./targets.md)
- [Roles and permissions](../reference/roles-and-permissions.md)
- [Find your error message](../fix/find-your-error-message.md)
