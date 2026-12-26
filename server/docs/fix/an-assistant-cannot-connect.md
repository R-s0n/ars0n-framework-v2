---
title: An assistant cannot connect
type: troubleshooting
summary: Address, token, permissions and network.
---

## What you see

Claude Code, Antigravity, Cursor, or Claude Desktop fails to connect to Ars0n Framework's MCP server, returns `401 Unauthorized` or `403`, times out, or refuses to run active scan tools.

## Why it happens

`mcp-server` fails closed on authentication (even locally), enforces an explicit `Host` allowlist (`MCP_ALLOWED_HOSTS`), binds sessions to the authenticated user, restricts write and secret tools by scope, and holds active hunting tools behind `GOAL_GATE`.

## Fix

### 1. Confirm `mcp-server` is running and healthy

```bash
curl -sS http://127.0.0.1:3001/health
```

You should get HTTP `200` with `"tools": 163`. If connection is refused locally, check `docker ps --filter name=mcp-server` and `docker logs --tail 50 ars0n-framework-v2-mcp-server-1`. On a production VPS (`docker-compose.prod.yml`), port `3001` is intentionally closed on the host and proxied through Caddy at `https://your-domain.example/mcp`.

### 2. Fix `401 Unauthorized`

Unauthenticated MCP calls are **always** refused, even on `127.0.0.1:3001`:

- **Local install:** Open **Account & Security > API Tokens**, mint an `ars0n_mcp_...` token with `mcp:read` (and optionally `mcp:hunt`), and pass `Authorization: Bearer ars0n_mcp_...` in your client config.
- **Server install (`https://your-domain.example/mcp`):** Complete the OAuth 2.1 browser consent flow at `/oauth/authorize` or send a valid `ars0n_mcp_...` Bearer token.

### 3. Fix `403` errors

- **`Host` header rejected:** `MCP_ALLOWED_HOSTS` defaults to `localhost,127.0.0.1,[::1],mcp-server`. Locally, connect to `http://127.0.0.1:3001/mcp` (not a LAN IP). On a server, make sure `ARS0N_DOMAIN` is set in `.env`.
- **`insufficient_scope`:** Your token only has `mcp:read`, or a tool requires `mcp:secrets` (an `admin`-only scope). Mint a token with the exact scopes needed. See [Choose what it may do](../assistants/choose-what-it-may-do.md).
- **`target_access_denied`:** The signed-in user does not have permission on that `restricted` target.

### 4. Fix active tools waiting on `GOAL_GATE`

If read tools work (`list_targets`, `search_docs`) but active scan tools tell the assistant to set a goal first, that is `GOAL_GATE` working as designed. Tell the assistant to call `manage_goals` with your target objective first. See [Goals and the goal gate](../assistants/goals-and-the-goal-gate.md).

### 5. Fix `mcp-remote` or Cloudflare SSE timeouts

- **npm rejects `--before` with `min-release-age`:** Add `"--userconfig=/path/to/empty-npmrc"` to the `npx` args for `mcp-remote@0.1.38`. See [Connect another assistant](../assistants/connect-another-assistant.md).
- **SSE disconnects after ~100 seconds behind Cloudflare:** Switch from `/sse` to Streamable HTTP (`/mcp`) or set DNS-only mode in Cloudflare for your VPS hostname.

## Still stuck

- Check `docker logs --tail 100 ars0n-framework-v2-mcp-server-1` and `docker logs --tail 100 ars0n-framework-v2-api-1`.
- See [Connect Claude Code](../assistants/connect-claude-code.md), [Connect another assistant](../assistants/connect-another-assistant.md), and [Get help](./get-help.md).
