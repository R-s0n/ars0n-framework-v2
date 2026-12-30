---
title: Company tools
type: api
summary: Network ranges, root domains and cloud assets.
---

## Endpoints

<!-- generated:endpoints -->
Total endpoints in this group: **69** (from 834 registered API bindings).

| Method | Path | Who may call it |
| --- | --- | --- |
| `POST` | `/api/amass-enum-company/run/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/amass-enum-company/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/amass-enum-company/{scan_id}/cloud-domains` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/amass-enum-company/{scan_id}/raw-results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/amass-intel-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/amass-intel-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/amass-intel/network-range/{id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/amass-intel/run` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/amass-intel/scan/{scan_id}/network-ranges` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/amass-intel/{scanID}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/amass-intel/{scan_id}/asn` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/amass-intel/{scan_id}/networks` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/attack-surface-assets/add` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/attack-surface-assets/{asset_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/attack-surface-assets/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/censys-company/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/censys-company/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/cloud-enum-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/cloud-enum-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/cloud-enum/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/cloud-enum/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/company-tools` | Signed-in user (api:read) |
| `GET` | `/api/company-tools/{scope_target_id}/settings` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/company-tools/{scope_target_id}/{tool}/settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/company-tools/{scope_target_id}/{tool}/settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/consolidate-attack-surface/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/consolidate-company-domains/{id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/consolidate-company-domains/{id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/consolidate-network-ranges/{id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/consolidate-network-ranges/{id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/consolidated-company-domains/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/consolidated-network-ranges/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/ctl-company/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/ctl-company/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/dnsx-company/run/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/dnsx-company/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/dnsx-company/{scan_id}/dns-records` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/dnsx-company/{scan_id}/raw-results` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/github-recon/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/github-recon/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/investigate-fqdns/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/investigate-fqdns/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/investigate/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/investigate/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/ip-port-scan/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/ip-port-scan/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/ip-port-scan/{scan_id}/discovered-ips` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/ip-port-scan/{scan_id}/live-web-servers` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/ip-port-scan/{scan_id}/metadata-results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/ip-port-scan/{scan_id}/metadata-scans` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/katana-company-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/katana-company-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/katana-company/run/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/katana-company/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/katana-company/target/{scope_target_id}/cloud-assets` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/metabigor-asn/run` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/metabigor-company/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/metabigor-company/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/metabigor-company/{scan_id}/asn` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/metabigor-company/{scan_id}/networks` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/metabigor-ip/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/metabigor-ip/{scan_id}/intelligence` | Target viewer, editor, owner, or admin (api:read) |
| `DELETE` | `/api/metabigor/network-range/{id}` | Target editor, owner, or admin (api:write) |
| `DELETE` | `/api/metabigor/scan/{scan_id}/network-ranges` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/metadata/run-company` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/securitytrails-company/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/securitytrails-company/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/shodan-company/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/shodan-company/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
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
