---
title: Settings and keys
type: api
summary: Rate limits, headers, keys and webhooks.
---

## Endpoints

<!-- generated:endpoints -->
Total endpoints in this group: **112** (from 835 registered API bindings).

| Method | Path | Who may call it |
| --- | --- | --- |
| `GET` | `/api/admin/audit-log` | Admin only |
| `GET` | `/api/admin/invites` | Admin only, from a signed-in browser |
| `POST` | `/api/admin/invites` | Admin only, from a signed-in browser |
| `DELETE` | `/api/admin/invites/{id}` | Admin only, from a signed-in browser |
| `GET` | `/api/admin/users` | Admin only, from a signed-in browser |
| `PATCH` | `/api/admin/users/{id}` | Admin only, from a signed-in browser |
| `POST` | `/api/admin/users/{id}/reset-password` | Admin only, from a signed-in browser |
| `POST` | `/api/admin/users/{id}/reset-two-factor` | Admin only, from a signed-in browser |
| `POST` | `/api/api-populator/process` | Admin only |
| `GET` | `/api/api/ai-api-keys` | Admin only |
| `POST` | `/api/api/ai-api-keys` | Admin only |
| `DELETE` | `/api/api/ai-api-keys/{id}` | Admin only |
| `PUT` | `/api/api/ai-api-keys/{id}` | Admin only |
| `GET` | `/api/api/api-keys` | Admin only |
| `POST` | `/api/api/api-keys` | Admin only |
| `GET` | `/api/api/api-keys/status` | Signed-in user (api:read) |
| `DELETE` | `/api/api/api-keys/{id}` | Admin only |
| `PUT` | `/api/api/api-keys/{id}` | Admin only |
| `PUT` | `/api/api/api-keys/{id}/select` | Admin only |
| `GET` | `/api/api/auto-scan-config` | Signed-in user (api:read) |
| `POST` | `/api/api/auto-scan-config` | Admin only |
| `GET` | `/api/api/auto-scan-state/{target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/api/auto-scan-state/{target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/api/auto-scan/session/start` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/api/auto-scan/session/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/api/auto-scan/session/{id}/cancel` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/api/auto-scan/session/{id}/final-stats` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/api/auto-scan/sessions` | Signed-in user (api:read) |
| `POST` | `/api/api/build-wordlist/{scope_target_id}/{type}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/api/company-domains/{scope_target_id}/{tool}` | Target viewer, editor, owner, or admin (api:read) |
| `DELETE` | `/api/api/company-domains/{scope_target_id}/{tool}/all` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/api/company-domains/{scope_target_id}/{tool}/{domain}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/api/database-export` | Admin only |
| `POST` | `/api/api/database-import` | Admin only |
| `POST` | `/api/api/database-import-base64` | Admin only |
| `POST` | `/api/api/database-import-url` | Admin only |
| `POST` | `/api/api/debug-export-file` | Admin only |
| `POST` | `/api/api/export-data` | Admin only |
| `POST` | `/api/api/google-dorking-domains` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/api/google-dorking-domains/{domain_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/api/google-dorking-domains/{target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/api/hackerone/program` | Signed-in user (api:read) |
| `GET` | `/api/api/hackerone/programs` | Signed-in user (api:read) |
| `POST` | `/api/api/hackerone/test-key` | Signed-in user (api:write) |
| `POST` | `/api/api/maintenance/prune` | Admin only |
| `GET` | `/api/api/mcp-config` | Signed-in user (api:read) |
| `POST` | `/api/api/mcp-config` | Admin only |
| `GET` | `/api/api/mcp-config/health` | Signed-in user (api:read) |
| `POST` | `/api/api/reverse-whois-domains` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/api/reverse-whois-domains/{domain_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/api/reverse-whois-domains/{target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/api/scope-targets-for-export` | Admin only |
| `GET` | `/api/api/scope-targets/{id}/shufflednscustom-scans` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/api/scope-targets/{id}/target-urls` | Target viewer, editor, owner, or admin (api:read) |
| `DELETE` | `/api/api/target-urls/{id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/api/target-urls/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `PUT` | `/api/api/target-urls/{id}/roi-score` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/api/target-urls/{id}/screenshot` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/assistant/events` | Signed-in user (api:read) |
| `POST` | `/api/assistant/events` | Signed-in user (api:write) |
| `GET` | `/api/attack-surface-asset-counts/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/custom-steps` | Signed-in user (api:read) |
| `POST` | `/api/custom-steps` | Admin only, from a signed-in browser |
| `DELETE` | `/api/custom-steps/{id}` | Admin only, from a signed-in browser |
| `PUT` | `/api/custom-steps/{id}` | Admin only, from a signed-in browser |
| `GET` | `/api/custom-tools` | Signed-in user (api:read) |
| `POST` | `/api/custom-tools` | Admin only, from a signed-in browser |
| `POST` | `/api/custom-tools/lookup` | Admin only, from a signed-in browser |
| `POST` | `/api/custom-tools/test` | Admin only, from a signed-in browser |
| `DELETE` | `/api/custom-tools/{id}` | Admin only, from a signed-in browser |
| `PUT` | `/api/custom-tools/{id}` | Admin only, from a signed-in browser |
| `GET` | `/api/discovered-endpoints/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/dnsx-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/dnsx-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/encryption-status` | Admin only |
| `POST` | `/api/endpoint-investigation/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/endpoint-investigation/{scope_target_id}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/endpoint-investigation/{scope_target_id}/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/endpoint-validation/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/endpoint-validation/{scope_target_id}/latest` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/endpoint-validation/{scope_target_id}/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/health` | Public (no sign-in required) |
| `GET` | `/api/hunt-coverage/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/mcp-config` | Signed-in user (api:read) |
| `POST` | `/api/mcp-config` | Admin only |
| `GET` | `/api/mcp-config/health` | Signed-in user (api:read) |
| `DELETE` | `/api/notable-objects/{object_id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/notable-objects/{object_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/notable-objects/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/notable-objects/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/oob-webhook` | Signed-in user (api:read) |
| `POST` | `/api/oob-webhook` | Admin only |
| `POST` | `/api/oob-webhook/rs0n/create` | Admin only |
| `POST` | `/api/oob-webhook/rs0n/sync` | Admin only |
| `POST` | `/api/oob-webhook/test` | Admin only |
| `DELETE` | `/api/security-controls/notes/{note_id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/security-controls/notes/{note_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/security-controls/{scope_target_id}/notes` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/security-controls/{scope_target_id}/notes` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/threat-notes` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/threat-notes/{note_id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/threat-notes/{note_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/threat-notes/{threat_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/tool-endpoint-counts/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/tool-endpoints/{scope_target_id}/{tool}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/tool-output/run/{tool}/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/tool-output/runs/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/tool-output/tools` | Signed-in user (api:read) |
| `GET` | `/api/user/preferences` | Signed-in user (api:read) |
| `PUT` | `/api/user/preferences` | Signed-in user (api:write) |
| `GET` | `/api/user/settings` | Signed-in user (api:read) |
| `POST` | `/api/user/settings` | Admin only |
<!-- /generated -->

## Fields

| Field | Value | Meaning |
| --- | --- | --- |
| `amass_rate_limit`, `httpx_rate_limit`, `nuclei_rate_limit`, etc. | Integer | Per-tool rate limit stored in global settings. |
| `custom_user_agent`, `custom_header` | String | Optional HTTP headers sent by HTTP-capable tools. |

## Examples

```tabs:lang
=== cURL
curl http://localhost/api/user/settings \
  -H "Authorization: Bearer $ARS0N_TOKEN"
=== Python
import os, requests

r = requests.get(
    "http://localhost/api/user/settings",
    headers={"Authorization": "Bearer " + os.environ["ARS0N_TOKEN"]},
)
print(r.status_code, r.json())
=== JavaScript
const r = await fetch("http://localhost/api/user/settings", {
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
