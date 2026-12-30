---
title: Wildcard tools
type: api
summary: Subdomains, merging and probing.
---

## Endpoints

<!-- generated:endpoints -->
Total endpoints in this group: **61** (from 830 registered API bindings).

| Method | Path | Who may call it |
| --- | --- | --- |
| `GET` | `/api/amass-enum-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/amass-enum-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/amass/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/amass/{scanID}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/amass/{scan_id}/asn` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/amass/{scan_id}/cloud` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/amass/{scan_id}/dns` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/amass/{scan_id}/ip` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/amass/{scan_id}/sp` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/amass/{scan_id}/subdomain` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/amass/{scan_id}/subnet` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/assetfinder/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/assetfinder/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/cewl-urls/run` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/cewl-wordlist/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/cewl-wordlist/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/cewl/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/cewl/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/consolidate-subdomains/{id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/consolidate-subdomains/{id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/consolidated-subdomains/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/ctl/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/ctl/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/gau-url-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/gau-url-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/gau-url/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/gau-url/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/gau/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/gau/{scanID}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/gospider-url-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/gospider-url-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/gospider-url/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/gospider-url/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/gospider/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/gospider/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/httpx-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/httpx-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/httpx/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/httpx/{scanID}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/metadata/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/metadata/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/metadata/{scan_id}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/nuclei-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/nuclei-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/nuclei-scan/{scan_id}/status` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/nuclei-screenshot/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/nuclei-screenshot/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/nuclei-templates` | Signed-in user (api:read) |
| `GET` | `/api/nuclei-templates/count` | Signed-in user (api:read) |
| `POST` | `/api/shuffledns/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/shuffledns/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/subdomainizer/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/subdomainizer/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/subfinder/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/subfinder/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/sublist3r/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/sublist3r/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/wildcard-tools` | Signed-in user (api:read) |
| `GET` | `/api/wildcard-tools/{scope_target_id}/settings` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/wildcard-tools/{scope_target_id}/{tool}/settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/wildcard-tools/{scope_target_id}/{tool}/settings` | Target editor, owner, or admin (api:write) |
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
