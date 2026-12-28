---
title: Endpoints
type: api
summary: Consolidate, investigate and edit endpoints.
---

## Endpoints

<!-- generated:endpoints -->
Total endpoints in this group: **70** (from 814 registered API bindings).

| Method | Path | Who may call it |
| --- | --- | --- |
| `GET` | `/api/archive-hosts/{tool}/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/arjun-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/arjun-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/arjun/results/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/arjun/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/arjun/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/consolidated-endpoints/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/consolidated-endpoints/{scope_target_id}/add` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/consolidated-endpoints/{scope_target_id}/consolidate` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/consolidated-endpoints/{scope_target_id}/count` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/consolidated-endpoints/{scope_target_id}/delete` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/consolidated-endpoints/{scope_target_id}/override` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/consolidated-endpoints/{scope_target_id}/repair-keys` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/consolidated-endpoints/{scope_target_id}/restore` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/consolidated-endpoints/{scope_target_id}/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/endpoint-scan/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/endpoint-scan/{scope_target_id}/cancel/{run_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/endpoint-scan/{scope_target_id}/latest` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/endpoint-scan/{scope_target_id}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/endpoint-scan/{scope_target_id}/status/{run_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/katana-url-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/katana-url-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/katana-url/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/katana-url/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/linkfinder-js-files/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/linkfinder-url-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/linkfinder-url-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/linkfinder-url/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/linkfinder-url/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/manual-crawl/capture` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/manual-crawl/capture/batch` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/manual-crawl/captures/target/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/manual-crawl/captures/target/{scope_target_id}/auth-candidates` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/manual-crawl/captures/{session_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/manual-crawl/cleanup` | Signed-in user (api:write) |
| `GET` | `/api/manual-crawl/endpoints/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/manual-crawl/heartbeat` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/manual-crawl/hosts/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/manual-crawl/hosts/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/manual-crawl/hosts/{scope_target_id}/promote` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/manual-crawl/hosts/{scope_target_id}/purge-out-of-scope` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/manual-crawl/probe-candidates/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/manual-crawl/sessions/all` | Signed-in user (api:read) |
| `GET` | `/api/manual-crawl/sessions/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/manual-crawl/start` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/manual-crawl/stop` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/param-enum/{scope_target_id}/preview` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/param-enum/{scope_target_id}/selection` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/param-enum/{scope_target_id}/targets` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/waf-probe/abort/{scan_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/waf-probe/config-schema` | Signed-in user (api:read) |
| `GET` | `/api/waf-probe/config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/waf-probe/config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/waf-probe/dry-run/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/waf-probe/recommendations/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/waf-probe/recommendations/{scope_target_id}/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/waf-probe/run` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/waf-probe/run-multi` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/waf-probe/run/{run_id}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/waf-probe/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/waf-probe/trip-ledger` | Signed-in user (api:read) |
| `GET` | `/api/waybackurls-url-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/waybackurls-url-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/waybackurls/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/waybackurls/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/x8-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/x8-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/x8/results/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/x8/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/x8/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
<!-- /generated -->

## Fields

| Field | Value | Meaning |
| --- | --- | --- |
| `scope_target_id` | UUID | Target URL scope target id. |
| `url` | Full HTTP(S) URL | Endpoint URL to add, validate, or investigate. |

## Examples

```tabs:lang
=== cURL
curl http://localhost/api/consolidated-endpoints/$TARGET_ID \
  -H "Authorization: Bearer $ARS0N_TOKEN"
=== Python
import os, requests

r = requests.get(
    f"http://localhost/api/consolidated-endpoints/{os.environ['TARGET_ID']}",
    headers={"Authorization": "Bearer " + os.environ["ARS0N_TOKEN"]},
)
print(r.status_code, r.json())
=== JavaScript
const r = await fetch(`http://localhost/api/consolidated-endpoints/${process.env.TARGET_ID}`, {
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
