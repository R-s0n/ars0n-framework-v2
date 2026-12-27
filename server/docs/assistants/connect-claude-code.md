---
title: Connect Claude Code
type: how-to
summary: Connect it with one command and one token.
---

## Before you start

- Make sure Ars0n Framework v2 is running and you have created your account. See [Create your account](../start/create-your-account.md).
- Confirm the MCP server responds on your local machine (`http://127.0.0.1:3001/health`) or your HTTPS server (`https://your-domain.example/mcp`).
- Decide which scopes to grant: `mcp:read` for read-only analysis, or `mcp:read` plus `mcp:hunt` to let Claude Code launch scans and update notes. See [Choose what it may do](./choose-what-it-may-do.md).

> [!NOTE]
> **Authentication is always required, even locally.** `mcp-server` refuses unauthenticated requests with `401 Unauthorized` on both `127.0.0.1:3001` and remote HTTPS hosts.

## Steps

### Option A: Local install with a scoped Bearer token

1. Sign in to Ars0n Framework at `http://localhost`.
2. Open **Account & Security** from the top-right account menu (or **Settings > MCP server**) and create a new MCP API token with the scopes you want (for example `mcp:read` and `mcp:hunt`).
3. Copy the generated `ars0n_mcp_...` token immediately. It is shown only once.
4. Register the server in Claude Code over Streamable HTTP:

```tabs:os
=== Windows
claude mcp add --transport http ars0n-framework http://127.0.0.1:3001/mcp --header "Authorization: Bearer ars0n_mcp_YOUR_TOKEN"
=== macOS and Linux
claude mcp add --transport http ars0n-framework http://127.0.0.1:3001/mcp \
  --header "Authorization: Bearer ars0n_mcp_YOUR_TOKEN"
```

### Option B: Remote HTTPS server with OAuth 2.1 (recommended for VPS)

When hosting behind Caddy with `docker-compose.prod.yml`, Claude Code discovers OAuth 2.1 automatically via `/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server`.

1. Register the HTTPS endpoint in Claude Code:

```bash
claude mcp add --transport http ars0n-framework https://your-domain.example/mcp
```

2. Run `/mcp` in Claude Code (or start a session) to trigger the browser sign-in flow at `/oauth/authorize`.
3. Sign in with your Ars0n Framework account and approve the requested scopes (`mcp:read`, `mcp:hunt`, and optionally `mcp:secrets` if you are an `admin`).

You can also pass a scoped `ars0n_mcp_...` Bearer token against `https://your-domain.example/mcp` if you prefer non-interactive authentication.

### Optional: load fewer tools

The full list has 163 tools and is about 405,000 characters long, roughly 100,000 tokens. That only matters when your assistant loads every tool at the start. To load the tools for one kind of target, add `?tools=` to the address:

```bash
claude mcp add --transport http ars0n-framework "http://127.0.0.1:3001/mcp?tools=wildcard" --header "Authorization: Bearer ars0n_mcp_YOUR_TOKEN"
```

- **`core`:** 64,000 characters. Targets, scans, results, goals, notes, the knowledge base and these docs.
- **`wildcard`:** 80,000 characters.
- **`company`:** 97,000 characters.
- **`url`:** 355,000 characters.
- **`all`:** Everything. This is the default.

Every set contains the `core` tools. See [MCP server](../reference/mcp-server.md) for the details.

## Check that it worked

1. Ask Claude Code to call `list_targets` or `search_docs`.
2. You should receive your scope target list (or documentation hits) without an authentication error.
3. In Ars0n Framework, the token or OAuth client appears under your account and can be revoked at any time.

## If something goes wrong

- **`401 Unauthorized`:** No token was sent, or the token was revoked or expired. Create a fresh `ars0n_mcp_...` token and re-add the header, or complete the OAuth 2.1 login again.
- **`403` on a specific tool:** The token lacks `mcp:hunt` or `mcp:secrets`, or your user account does not have edit permission on that restricted target.
- **The assistant says it does not have a tool:** The address may have `?tools=`, which leaves tools out. Remove it, or choose another set, and connect again.
- **Connection refused on `127.0.0.1:3001`:** Verify `ars0n-framework-v2-mcp-server-1` is running with `docker ps`.
- See [An assistant cannot connect](../fix/an-assistant-cannot-connect.md).

## Related pages

- [Connect another assistant](./connect-another-assistant.md)
- [Choose what it may do](./choose-what-it-may-do.md)
- [Goals and the goal gate](./goals-and-the-goal-gate.md)
- [Let an AI assistant do your recon](../tutorials/let-an-ai-assistant-do-your-recon.md)
