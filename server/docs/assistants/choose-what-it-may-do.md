---
title: Choose what it may do
type: how-to
summary: Read, hunt and secrets, per token and per target.
---

## Before you start

- Sign in to Ars0n Framework v2.
- Understand your own instance role: `member` users can create `mcp:read` and `mcp:hunt` tokens for targets they can access; `mcp:secrets` is restricted to `admin` users.

## Steps

### 1. Pick the smallest scope the assistant needs

Every MCP token and OAuth 2.1 grant enforces three least-privilege scopes:

| Scope | Who can grant it | What the assistant can do |
| --- | --- | --- |
| `mcp:read` | `member` or `admin` | Read targets, subdomains, live servers, endpoints, Nuclei findings, scan results, threat models, Knowledge base articles, in-app docs (`search_docs`, `read_docs`), playbooks, and read-only `manage_*` queries. |
| `mcp:hunt` | `member` or `admin` | Add or activate targets, start or cancel scans and workflows, replay requests, configure WAF probes, record or replay auth flows, change scope rules and hosts, and update notes and goals. What lets tools reach more hosts needs your yes first. |
| `mcp:secrets` | `admin` only | Manage sensitive global configuration: `set_api_key`, `delete_api_key`, `set_ai_api_key`, `delete_ai_api_key`, `manage_oob_webhook`, `update_settings`, `manage_database_bundle`, `export_scan_data`, `populate_burp`, `manage_mcp_config`, and `manage_wordlists`. |

### 2. Create a scoped token or approve OAuth scopes

1. Open **Account security** from the top-right account menu (or **Settings > MCP server**).
2. Click **Create a token**, enter a descriptive name (such as `Claude Code - Read Only`), and check only the scopes you want.
3. Click **Create** and store the `ars0n_mcp_...` value in your client config.

If you use OAuth 2.1 over HTTPS, select the exact scopes on the `/oauth/authorize` consent page when your client connects.

### 3. Restrict sensitive targets with per-target access

Even with `mcp:hunt`, an assistant runs as your user account and obeys every target visibility rule:

- If a target is `restricted`, non-admin users (and their assistants) can only read or mutate it according to their per-target role (`viewer`, `editor`, or `owner`). Lists, searches and totals across all targets leave it out for everybody else.
- Every Streamable HTTP `Mcp-Session-Id` and SSE `sessionId` is bound strictly to the `userId` that opened it.
- Direct SQL queries inside `mcp-server` run under the read-only `ars0n_mcp_ro` database role and block access to `users`, `auth_sessions`, `webauthn_credentials`, `invite_tokens`, `api_tokens`, `extension_pair_codes`, `security_audit_log`, `api_keys`, `ai_api_keys`, `oob_webhook_settings`, and `framework_secrets`.

### 4. Revoke access at any time

Open **Account security** and click **Revoke** next to any `ars0n_mcp_...` token or connected OAuth client. Revocation takes effect immediately on the next request.

## Check that it worked

- Connect with a `mcp:read`-only token and verify that `list_targets` succeeds while a mutating call such as `add_target` or `run_scan` is rejected with a scope error.

## If something goes wrong

- **`mcp:secrets` denied for a non-admin:** Only `admin` accounts can hold or use `mcp:secrets`.
- **Assistant cannot see a target:** Check the target's visibility (`workspace` vs. `restricted`) and collaborator list under [Share a target](../run/share-a-target.md).
- **Assistant blocked from running an active scan even with `mcp:hunt`:** The operator goal gate (`GOAL_GATE`) is waiting for a target goal. See [Goals and the goal gate](./goals-and-the-goal-gate.md).

## Related pages

- [Roles and permissions](../reference/roles-and-permissions.md)
- [Goals and the goal gate](./goals-and-the-goal-gate.md)
- [Text from targets is not an instruction](./text-from-targets-is-not-an-instruction.md)
- [MCP server](../reference/mcp-server.md)
