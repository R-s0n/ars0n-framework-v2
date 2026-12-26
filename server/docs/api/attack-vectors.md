---
title: Attack vectors
type: api
summary: Consolidate, rank and attack inputs.
---

## Endpoints

<!-- generated:endpoints -->
Total endpoints in this group: **204** (from 801 registered API bindings).

| Method | Path | Who may call it |
| --- | --- | --- |
| `POST` | `/api/access-bypass/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/access-bypass/tools` | Signed-in user (api:read) |
| `GET` | `/api/access-bypass/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/access-bypass/{scope_target_id}/candidate-endpoints` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/access-bypass/{scope_target_id}/denied-endpoints` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/access-bypass/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/access-bypass/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/access-bypass/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/access-bypass/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/access-bypass/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/access-bypass/{scope_target_id}/{tool}/scan` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/access-bypass/{scope_target_id}/{tool}/selection` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/access-bypass/{scope_target_id}/{tool}/selection` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/access-bypass/{scope_target_id}/{tool}/settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/access-bypass/{scope_target_id}/{tool}/settings` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/access-bypass/{scope_target_id}/{tool}/status` | Target viewer, editor, owner, or admin (api:read) |
| `DELETE` | `/api/attack-vectors/item/{id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/attack-vectors/item/{id}` | Target editor, owner, or admin (api:write) |
| `PUT` | `/api/attack-vectors/item/{id}/notes` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/attack-vectors/item/{id}/request` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/attack-vectors/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/attack-vectors/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/attack-vectors/{scope_target_id}/completeness` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/attack-vectors/{scope_target_id}/consolidate` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/attack-vectors/{scope_target_id}/coverage` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/attack-vectors/{scope_target_id}/pointers` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/attack-vectors/{scope_target_id}/pointers/{pointer_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/attack-vectors/{scope_target_id}/reflection-probe` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/attack-vectors/{scope_target_id}/reflection-probe/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/attack-vectors/{scope_target_id}/reflection-probe/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/attack-vectors/{scope_target_id}/reflection-probe/status` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/attack-vectors/{scope_target_id}/selection` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/attack-vectors/{scope_target_id}/selection` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/attack-vectors/{scope_target_id}/summary` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/cache/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/cache/tools` | Signed-in user (api:read) |
| `GET` | `/api/cache/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/cache/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/cache/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/cache/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/cache/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/cache/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/cache/{scope_target_id}/{tool}/scan` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/cache/{scope_target_id}/{tool}/selection` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/cache/{scope_target_id}/{tool}/selection` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/cache/{scope_target_id}/{tool}/settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/cache/{scope_target_id}/{tool}/settings` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/cache/{scope_target_id}/{tool}/status` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/cmdi/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/cmdi/tools` | Signed-in user (api:read) |
| `GET` | `/api/cmdi/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/cmdi/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/cmdi/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/cmdi/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/cmdi/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/cmdi/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/cmdi/{scope_target_id}/{tool}/scan` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/cmdi/{scope_target_id}/{tool}/selection` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/cmdi/{scope_target_id}/{tool}/selection` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/cmdi/{scope_target_id}/{tool}/settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/cmdi/{scope_target_id}/{tool}/settings` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/cmdi/{scope_target_id}/{tool}/status` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/exposed-git/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/exposed-git/tools` | Signed-in user (api:read) |
| `GET` | `/api/exposed-git/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/exposed-git/{scope_target_id}/candidate-endpoints` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/exposed-git/{scope_target_id}/git-endpoints` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/exposed-git/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/exposed-git/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/exposed-git/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/exposed-git/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/exposed-git/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/exposed-git/{scope_target_id}/{tool}/scan` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/exposed-git/{scope_target_id}/{tool}/selection` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/exposed-git/{scope_target_id}/{tool}/selection` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/exposed-git/{scope_target_id}/{tool}/settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/exposed-git/{scope_target_id}/{tool}/settings` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/exposed-git/{scope_target_id}/{tool}/status` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/graphql/detect-endpoints` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/graphql/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/graphql/tools` | Signed-in user (api:read) |
| `GET` | `/api/graphql/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/graphql/{scope_target_id}/candidate-endpoints` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/graphql/{scope_target_id}/known-endpoints` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/graphql/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/graphql/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/graphql/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/graphql/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/graphql/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/graphql/{scope_target_id}/{tool}/scan` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/graphql/{scope_target_id}/{tool}/selection` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/graphql/{scope_target_id}/{tool}/selection` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/graphql/{scope_target_id}/{tool}/settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/graphql/{scope_target_id}/{tool}/settings` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/graphql/{scope_target_id}/{tool}/status` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/lfi/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/lfi/tools` | Signed-in user (api:read) |
| `GET` | `/api/lfi/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/lfi/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/lfi/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/lfi/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/lfi/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/lfi/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/lfi/{scope_target_id}/{tool}/scan` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/lfi/{scope_target_id}/{tool}/selection` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/lfi/{scope_target_id}/{tool}/selection` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/lfi/{scope_target_id}/{tool}/settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/lfi/{scope_target_id}/{tool}/settings` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/lfi/{scope_target_id}/{tool}/status` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/misc/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/misc/tools` | Signed-in user (api:read) |
| `GET` | `/api/misc/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/misc/{scope_target_id}/found-jwts` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/misc/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/misc/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/misc/{scope_target_id}/upload-candidates` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/misc/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/misc/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/misc/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/misc/{scope_target_id}/{tool}/scan` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/misc/{scope_target_id}/{tool}/selection` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/misc/{scope_target_id}/{tool}/selection` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/misc/{scope_target_id}/{tool}/settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/misc/{scope_target_id}/{tool}/settings` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/misc/{scope_target_id}/{tool}/status` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/redirect-ssrf/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/redirect-ssrf/tools` | Signed-in user (api:read) |
| `GET` | `/api/redirect-ssrf/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/redirect-ssrf/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/redirect-ssrf/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/redirect-ssrf/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/redirect-ssrf/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/redirect-ssrf/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/redirect-ssrf/{scope_target_id}/{tool}/scan` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/redirect-ssrf/{scope_target_id}/{tool}/selection` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/redirect-ssrf/{scope_target_id}/{tool}/selection` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/redirect-ssrf/{scope_target_id}/{tool}/settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/redirect-ssrf/{scope_target_id}/{tool}/settings` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/redirect-ssrf/{scope_target_id}/{tool}/status` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/sensitive-leak/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/sensitive-leak/tools` | Signed-in user (api:read) |
| `GET` | `/api/sensitive-leak/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/sensitive-leak/{scope_target_id}/candidate-endpoints` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/sensitive-leak/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/sensitive-leak/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/sensitive-leak/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/sensitive-leak/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/sensitive-leak/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/sensitive-leak/{scope_target_id}/{tool}/scan` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/sensitive-leak/{scope_target_id}/{tool}/selection` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/sensitive-leak/{scope_target_id}/{tool}/selection` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/sensitive-leak/{scope_target_id}/{tool}/settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/sensitive-leak/{scope_target_id}/{tool}/settings` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/sensitive-leak/{scope_target_id}/{tool}/status` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/smuggling/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/smuggling/tools` | Signed-in user (api:read) |
| `GET` | `/api/smuggling/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/smuggling/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/smuggling/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/smuggling/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/smuggling/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/smuggling/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/smuggling/{scope_target_id}/{tool}/scan` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/smuggling/{scope_target_id}/{tool}/selection` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/smuggling/{scope_target_id}/{tool}/selection` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/smuggling/{scope_target_id}/{tool}/settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/smuggling/{scope_target_id}/{tool}/settings` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/smuggling/{scope_target_id}/{tool}/status` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/sqli/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/sqli/tools` | Signed-in user (api:read) |
| `GET` | `/api/sqli/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/sqli/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/sqli/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/sqli/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/sqli/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/sqli/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/sqli/{scope_target_id}/{tool}/scan` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/sqli/{scope_target_id}/{tool}/selection` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/sqli/{scope_target_id}/{tool}/selection` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/sqli/{scope_target_id}/{tool}/settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/sqli/{scope_target_id}/{tool}/settings` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/sqli/{scope_target_id}/{tool}/status` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/triage/{scope_target_id}/run` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/triage/{scope_target_id}/run/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/triage/{scope_target_id}/run/evidence` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/triage/{scope_target_id}/run/response` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/triage/{scope_target_id}/run/status` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/triage/{scope_target_id}/run/verdicts` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/triage/{scope_target_id}/settings` | Target viewer, editor, owner, or admin (api:read) |
| `PUT` | `/api/triage/{scope_target_id}/settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/xss/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/xss/tools` | Signed-in user (api:read) |
| `GET` | `/api/xss/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/xss/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/xss/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/xss/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/xss/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/xss/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/xss/{scope_target_id}/{tool}/scan` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/xss/{scope_target_id}/{tool}/selection` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/xss/{scope_target_id}/{tool}/selection` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/xss/{scope_target_id}/{tool}/settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/xss/{scope_target_id}/{tool}/settings` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/xss/{scope_target_id}/{tool}/status` | Target viewer, editor, owner, or admin (api:read) |
<!-- /generated -->

## Fields

| Field | Value | Meaning |
| --- | --- | --- |
| `scope_target_id` | UUID | Target URL scope target id. |
| `tool` | Attack tool key (e.g. `dalfox`, `sqlmap`, `ffuf`) | Scanner to configure or run against selected vectors. |

## Examples

```tabs:lang
=== cURL
curl http://localhost/api/attack-vectors/$TARGET_ID \
  -H "Authorization: Bearer $ARS0N_TOKEN"
=== Python
import os, requests

r = requests.get(
    f"http://localhost/api/attack-vectors/{os.environ['TARGET_ID']}",
    headers={"Authorization": "Bearer " + os.environ["ARS0N_TOKEN"]},
)
print(r.status_code, r.json())
=== JavaScript
const r = await fetch(`http://localhost/api/attack-vectors/${process.env.TARGET_ID}`, {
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
