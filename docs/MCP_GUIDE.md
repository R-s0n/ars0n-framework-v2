# MCP Server & AI Assistant Guide

Ars0n Framework v2 ships with a built-in **Model Context Protocol (MCP) server** (`docker/mcp-server`) that exposes **161 tools**, **20 methodology-anchored agent roles**, a vendored bug bounty knowledge base, per-class attack playbooks, and the operator goal gate (`GOAL_GATE`) to MCP-capable AI clients such as Claude Code, Antigravity, Cursor, and Claude Desktop.

## Endpoints and Transports

`mcp-server` starts automatically with the stack on port `3001` (bound to `127.0.0.1:3001` in local dev, or proxied via HTTPS by Caddy in `docker-compose.prod.yml`):

| Endpoint | Transport / Purpose |
| --- | --- |
| `POST /mcp`, `GET /mcp`, `DELETE /mcp` | **Streamable HTTP** (recommended MCP transport, session-bound via `Mcp-Session-Id`). |
| `GET /sse`, `POST /messages` | **Legacy SSE** transport (enabled by default; disable with `MCP_ENABLE_LEGACY_SSE=false`). |
| `GET /.well-known/oauth-protected-resource` | OAuth 2.1 Protected Resource Metadata (RFC 9728). |
| `GET /.well-known/oauth-authorization-server` | OAuth 2.1 Authorization Server Metadata (PKCE S256 + Dynamic Client Registration). |
| `/oauth/register`, `/oauth/authorize`, `/oauth/token` | OAuth 2.1 Dynamic Client Registration, sign-in consent flow, and token exchange. |
| `GET /health` | Health check returning live `version`, actual runtime registered `tools` count (`161`), and enabled `transports`. |

Verify the server is running locally:

```bash
curl -sS http://127.0.0.1:3001/health
```

## Authentication, Scopes, and RBAC

### Scopes

All MCP credentials (whether OAuth 2.1 tokens or personal API Bearer tokens minted in the UI) enforce least-privilege scopes:

| Scope | Allowed Operations |
| --- | --- |
| `mcp:read` | Read-only queries across targets, subdomains, endpoints, Nuclei findings, scan results, threat models, knowledge base, playbooks, and read-only actions on `manage_*` tools. |
| `mcp:hunt` | Write and execution mutations: adding/activating targets, launching/canceling scans and workflows, replaying requests, configuring WAF probes, recording auth flows, and updating notes/goals. |
| `mcp:secrets` | Admin-only secret and global configuration tools: `set_api_key`, `delete_api_key`, `set_ai_api_key`, `delete_ai_api_key`, `manage_oob_webhook`, `update_settings`, `manage_database_bundle`, `export_scan_data`, `populate_burp`, `manage_mcp_config`, and `manage_wordlists`. |

Additional security controls enforced on every MCP call:
- **Per-target ACLs:** Every authenticated principal can only read or mutate targets they own or have explicit ACL grants on (admins can access all targets).
- **Session ownership binding:** Every `Mcp-Session-Id` (Streamable HTTP) and SSE `sessionId` is strictly bound to the `userId` that opened it.
- **SQL table denylist:** Direct SQL queries inside `mcp-server` block access to credential and auth tables (`users`, `auth_sessions`, `webauthn_credentials`, `invite_tokens`, `api_tokens`, `extension_pair_codes`, `security_audit_log`, `api_keys`, `ai_api_keys`, `oob_webhook_settings`, `framework_secrets`).
- **Prompt-injection boundary:** Tool outputs that return raw target-controlled HTTP responses, banners, HTML, headers, or scan results are wrapped with an explicit untrusted-recon data boundary (`UNTRUSTED_RECON_BOUNDARY`).
- **DNS-rebinding protection:** `MCP_ALLOWED_HOSTS` validates the `Host` header before every route (including `/health`).

### Local Mode vs Public Mode (`ARS0N_PUBLIC_MODE=true`)

- **Local (`http://127.0.0.1:3001`):** For backwards compatibility on localhost, unauthenticated calls are allowed when `MCP_REQUIRE_AUTH` and `MCP_AUTH_TOKEN` are unset. To enforce authentication locally, set `MCP_REQUIRE_AUTH=true` or mint a scoped Bearer token (`ars0n_mcp_...`) in **Settings -> MCP / API Tokens** in the web UI.
- **Public VPS (`docker-compose.prod.yml`):** Automatically sets `ARS0N_PUBLIC_MODE=true`, `MCP_REQUIRE_AUTH=true`, `MCP_PUBLIC_URL=https://${ARS0N_DOMAIN}`, and locks `MCP_ALLOWED_HOSTS` to `${ARS0N_DOMAIN},mcp-server`. Unauthenticated requests receive `401 Unauthorized` with `WWW-Authenticate: Bearer resource_metadata="..."`, triggering OAuth 2.1 discovery automatically in modern MCP clients.

## Connecting AI Clients

### 1. Remote HTTPS with OAuth 2.1 (Recommended for VPS Deployments)

Modern MCP clients that support Streamable HTTP + OAuth 2.1 (such as Antigravity and Claude Code) can connect straight to `https://your-domain.example/mcp`:

```bash
claude mcp add --transport http ars0n-framework https://ars0n.example.com/mcp
```

When prompted, complete the browser sign-in consent screen at `/oauth/authorize` and select the scopes (`mcp:read`, `mcp:hunt`, optionally `mcp:secrets`) to grant that client.

### 2. Scoped Bearer Token (Local or Remote)

Mint a revocable `ars0n_mcp_...` token in the Ars0n Framework UI (**Account / API Tokens**), then pass it in `Authorization: Bearer <token>`:

```bash
claude mcp add --transport http ars0n-framework http://127.0.0.1:3001/mcp \
  --header "Authorization: Bearer ars0n_mcp_YOUR_TOKEN"
```

### 3. Legacy SSE Clients

```bash
claude mcp add --transport sse ars0n-framework http://127.0.0.1:3001/sse
```

### 4. Stdio-Only Clients (Claude Desktop via Pinned `mcp-remote`)

If your client only supports local stdio MCP servers, bridge via the vetted, pinned `mcp-remote@0.1.38` package:

```json
{
  "mcpServers": {
    "ars0n-framework": {
      "command": "npx",
      "args": [
        "-y",
        "--before=2026-10-15T00:00:00Z",
        "mcp-remote@0.1.38",
        "http://127.0.0.1:3001/mcp"
      ]
    }
  }
}
```

Keep both pins (`mcp-remote@0.1.38` and `--before=2026-10-15T00:00:00Z`) because `npx` runs on your host outside Docker. If your `~/.npmrc` sets `min-release-age`, add `"--userconfig=/path/to/empty-npmrc"` to `args` (npm 11.10+ rejects combining `min-release-age` and `--before`).

## Agent Roles, Education Layer, and `GOAL_GATE`

Ars0n Framework v2 includes an AI guidance layer designed to keep LLM hunting methodical:

- **20 Agent Roles (`manage_agent_roles`):** Covers recon, mapping, scanning, bypass, analysis, and support mandates. Each role specifies advisory tool boundaries, entry/exit criteria, a measured definition of done, and handoffs to the next role.
- **Operator Goal Gate (`GOAL_GATE` / `manage_goals`):** Active hunting tools hold until a PoC-backed objective is defined for the target, preventing unfocused scanning.
- **Context Budget (`manage_context`):** Tracks character usage across output tiers and supports strategy resets (`CONTEXT_STRATEGY_GATE=on`) so long hunts do not bloat the context window.
- **Knowledge Base & Playbooks:** `browse_knowledge_base`, `search_knowledge_base`, `get_attack_playbook`, `get_session_refresh_playbook`, and `whats_next` give agents structured bug bounty methodology grounded in actual scan state.

## Environment Variables Reference

| Variable | Default | Purpose |
| --- | --- | --- |
| `MCP_PORT` | `3001` | Listening HTTP port inside the container. |
| `MCP_REQUIRE_AUTH` | `false` (`true` in prod) | Require OAuth 2.1 or scoped `ars0n_mcp_` Bearer tokens on all MCP endpoints. |
| `MCP_AUTH_TOKEN` | unset | Optional static legacy Bearer token for local setups. |
| `MCP_PUBLIC_URL` | derived from Host | Canonical public origin (`https://ars0n.example.com`) used in OAuth 2.1 metadata. |
| `MCP_ALLOWED_HOSTS` | `localhost,127.0.0.1,[::1],mcp-server` | Comma-separated Host header allowlist (DNS-rebinding protection). |
| `MCP_ENABLE_LEGACY_SSE` | `true` | Enable or disable `/sse` and `/messages` alongside Streamable HTTP `/mcp`. |
| `MCP_MAX_TOOL_INPUT_ELEMENTS` | `10000` | Cap on array elements + object keys per tool call to prevent Zod memory exhaustion. |
| `MCP_API_TIMEOUT_MS` | `30000` | Timeout in milliseconds for internal calls to `api:8443`. |
| `GOAL_GATE` | `on` | Controls whether active hunt mutations require an active target goal. |
| `CONTEXT_STRATEGY_GATE` | `off` | When `on`, drops disposable strategy-tier hints upon strategy change. |
