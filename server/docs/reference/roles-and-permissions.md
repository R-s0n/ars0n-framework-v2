---
title: Roles and permissions
type: reference
summary: Admin, member, owner, editor and viewer.
---

## The list

Ars0n Framework v2 enforces two layers of access control across all 801 Go API routes (`server/routePolicy.go`), the web UI, and the MCP server: **instance roles** (`admin` and `member`) and **per-target access** (`workspace` vs. `restricted` visibility plus `owner`, `editor`, and `viewer` collaborator roles).

### Instance roles

| Role | What this user can do | What is restricted |
| --- | --- | --- |
| **`admin`** | Everything a `member` can do, plus: manage users and single-use invites, view the security audit log, manage global third-party API keys, AI keys, OOB webhooks, shared wordlists, `.rs0n` / CSV export and import, local Burp Suite populate, database maintenance/pruning, `mcp:secrets` tokens, and audited override access to `restricted` targets. | Admin override actions on `restricted` targets are recorded in `security_audit_log`. |
| **`member`** | Create scope targets, view and work on `workspace` targets, collaborate on `restricted` targets shared with them, clone and edit their own custom workflows, take notes, run scans on targets they can edit, and mint personal `api`, `mcp:read`, `mcp:hunt`, and extension tokens. | Cannot access `/admin/*`, global API/AI keys, OOB webhook secrets, shared wordlist uploads, `.rs0n` / CSV export/import, Burp populate, or `mcp:secrets`. |

### Target visibility and per-target roles

| Visibility | Who can see the target |
| --- | --- |
| **`workspace`** | Every active signed-in user on the instance. |
| **`restricted`** | Only the target's creator/`owner`, explicitly added collaborators, and instance `admin` users. Child targets created inside a `restricted` parent inherit `restricted` visibility and collaborators automatically. |

| Per-target role | Read results & notes | Run scans, edit rules, replay, add notes | Manage visibility, collaborators & delete target |
| --- | --- | --- | --- |
| **`viewer`** | Yes | No | No |
| **`editor`** | Yes | Yes | No |
| **`owner`** | Yes | Yes | Yes |

### Token scopes (API, MCP, and Chrome extension)

| Client type | Token prefix | Available scopes | Notes |
| --- | --- | --- | --- |
| **Command line (REST API)** | Personal API token | `api:read`, `api:write` | Runs as the issuing user; cannot exceed the user's instance role or target ACLs. |
| **MCP client (AI assistant)** | `ars0n_mcp_...` or OAuth 2.1 | `mcp:read`, `mcp:hunt`, `mcp:secrets` (`admin` only) | Session IDs are bound to the user; SQL reads use read-only role `ars0n_mcp_ro`. |
| **Browser extension** | `ars0n_ext_...` | `targets:read`, `scope_rules:read`, `crawl:write`, `auth_recording:write` | Fixed least-privilege scopes minted via 1-click pairing code; cannot access admin endpoints or other routes. |

## Notes

- Every route in `server/routePolicy.go` fails closed if unclassified (`403 unclassified_route`) or unauthenticated (`401 unauthorized`).
- Only health/version and login/setup/invite/extension-exchange endpoints are public.

## Related pages

- [Add people and set roles](../run/add-people-and-set-roles.md)
- [Share a target](../run/share-a-target.md)
- [Choose what it may do](../assistants/choose-what-it-may-do.md)
- [Answers and errors](../api/answers-and-errors.md)
