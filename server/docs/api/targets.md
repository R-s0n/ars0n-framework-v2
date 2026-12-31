---
title: Targets
type: api
summary: Add, list, activate, share and delete scope targets.
---

## Endpoints

<!-- generated:endpoints -->
Total endpoints in this group: **78** (from 836 registered API bindings).

| Method | Path | Who may call it |
| --- | --- | --- |
| `POST` | `/api/scope-rules` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/scope-rules/from-import` | Signed-in user (api:write) |
| `POST` | `/api/scope-rules/preview` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/scope-rules/{rule_id}` | Target editor, owner, or admin (api:write) |
| `PATCH` | `/api/scope-rules/{rule_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/scope-rules/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `PUT` | `/api/scope-rules/{scope_target_id}/whole-domain` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/scope-target-metrics` | Signed-in user (api:read) |
| `GET` | `/api/scope-target-percentages` | Signed-in user (api:read) |
| `GET` | `/api/scope-target/{scope_target_id}/live-web-servers-count` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scope-targets/{scope_target_id}/hunt-coverage` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/scopetarget/add` | Signed-in user (api:write) |
| `DELETE` | `/api/scopetarget/delete/{id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/scopetarget/read` | Signed-in user (api:read) |
| `GET` | `/api/scopetarget/{id}/access` | Target viewer, editor, owner, or admin (api:read) |
| `PUT` | `/api/scopetarget/{id}/access` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/scopetarget/{id}/activate` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/scopetarget/{id}/asset-changes` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/asset-scans` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/assets` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/children` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/scopetarget/{id}/children` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/scopetarget/{id}/custom-tools/runs` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/custom-tools/runs/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/scopetarget/{id}/custom-tools/{tool_id}/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/scopetarget/{id}/data` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/scopetarget/{id}/members` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/scopetarget/{id}/members/{user_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/scopetarget/{id}/nuclei-screenshot/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/scopetarget/{id}/progress` | Target viewer, editor, owner, or admin (api:read) |
| `PUT` | `/api/scopetarget/{id}/progress/marks` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/scopetarget/{id}/recommendations` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/amass` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/amass-enum-company` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/amass-intel` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/arjun` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/assetfinder` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/censys-company` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/cewl` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/cloud-enum` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/ctl` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/ctl-company` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/dnsx-company` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/ffuf-url` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/gau` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/gau-url` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/github-recon` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/gospider` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/gospider-url` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/httpx` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/investigate` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/ip-port` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/katana-company` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/katana-url` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/linkfinder-url` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/metabigor-company` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/metadata` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/nuclei` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/nuclei-screenshot` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/scopetarget/{id}/scans/nuclei/start` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/scopetarget/{id}/scans/securitytrails-company` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/shodan-company` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/shuffledns` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/subdomainizer` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/subfinder` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/sublist3r` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/waf-probe` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/waybackurls` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/x8` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/wildcard-candidates` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/wildcard-nuclei-targets` | Target viewer, editor, owner, or admin (api:read) |
| `PUT` | `/api/scopetarget/{id}/workflow` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/workflows` | Signed-in user (api:read) |
| `POST` | `/api/workflows` | Signed-in user (api:write) |
| `POST` | `/api/workflows/import` | Signed-in user (api:write) |
| `DELETE` | `/api/workflows/{id}` | Signed-in user (api:write) |
| `PUT` | `/api/workflows/{id}` | Signed-in user (api:write) |
<!-- /generated -->

## Fields

| Field | Value | Meaning |
| --- | --- | --- |
| `type` | `Company`, `Wildcard`, or `URL` | Required. Decides which workflow opens. |
| `scope_target` | String | Required. A company name, `*.northwind.example`, or a URL. |
| `mode` | `Passive` or `Active` | Optional. Defaults to `Passive`. |
| `visibility` | `workspace` or `restricted` | Optional. Defaults to `workspace`. |
| `whole_domain` | `true` or `false` | Optional, for a `URL` only. `true` lets tools request every host of its domain. Defaults to `false`. |

## Examples

```tabs:lang
=== cURL
curl -X POST http://localhost/api/scopetarget/add \
  -H "Authorization: Bearer $ARS0N_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"type":"Wildcard","scope_target":"*.northwind.example","mode":"Passive"}'
=== Python
import os, requests

r = requests.post(
    "http://localhost/api/scopetarget/add",
    headers={"Authorization": "Bearer " + os.environ["ARS0N_TOKEN"]},
    json={"type": "Wildcard", "scope_target": "*.northwind.example", "mode": "Passive"},
)
print(r.status_code, r.json())
=== JavaScript
const r = await fetch("http://localhost/api/scopetarget/add", {
  method: "POST",
  headers: {
    Authorization: `Bearer ${process.env.ARS0N_TOKEN}`,
    "Content-Type": "application/json",
  },
  body: JSON.stringify({ type: "Wildcard", scope_target: "*.northwind.example", mode: "Passive" }),
});
console.log(r.status, await r.json());
```

## Errors

- `400 Bad Request`: invalid field or path parameter.
- `401 Unauthorized`: missing, expired, or revoked session cookie or Bearer token.
- `403 Forbidden`: insufficient token scope (`api:read` vs `api:write`) or target access role.
- `404 Not Found`: target or resource ID does not exist or is not visible to your account.

See [Answers and errors](./answers-and-errors.md) for the complete status code table.
