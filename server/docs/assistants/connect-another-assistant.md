---
title: Connect another assistant
type: how-to
summary: Antigravity, Cursor, Claude Desktop and older clients.
---

## Before you start

- Make sure Ars0n Framework v2 is running and you have created your account.
- Mint a scoped `ars0n_mcp_...` Bearer token under **Account & Security** (required for local `http://127.0.0.1:3001` connections, or use OAuth 2.1 over HTTPS on a server).
- Choose the transport your client supports:
  - **Streamable HTTP (recommended):** `http://127.0.0.1:3001/mcp` or `https://your-domain.example/mcp`
  - **Legacy SSE:** `http://127.0.0.1:3001/sse` or `https://your-domain.example/sse` (enabled by default unless `MCP_ENABLE_LEGACY_SSE=false`)
  - **Stdio bridge (`mcp-remote`):** For desktop apps that only launch local stdio commands

## Steps

### Antigravity or Cursor (Streamable HTTP)

Add a remote MCP server entry pointing to `/mcp` with your `Authorization` header (for local installs) or OAuth 2.1 (for remote HTTPS servers):

```json
{
  "mcpServers": {
    "ars0n-framework": {
      "url": "http://127.0.0.1:3001/mcp",
      "headers": {
        "Authorization": "Bearer ars0n_mcp_YOUR_TOKEN"
      }
    }
  }
}
```

For a remote HTTPS server that supports OAuth 2.1, omit `headers` and set `"url": "https://your-domain.example/mcp"` so your client completes the browser OAuth 2.1 sign-in flow automatically.

### Legacy SSE clients

If your client only supports the older Server-Sent Events transport, point it to `/sse` and send your Bearer token in the `Authorization` header:

```bash
claude mcp add --transport sse ars0n-framework http://127.0.0.1:3001/sse \
  --header "Authorization: Bearer ars0n_mcp_YOUR_TOKEN"
```

### Claude Desktop and stdio-only clients (via pinned `mcp-remote`)

If your client cannot talk to an HTTP MCP server directly, bridge it through the vetted, pinned `mcp-remote@0.1.38` package:

```json
{
  "mcpServers": {
    "ars0n-framework": {
      "command": "npx",
      "args": [
        "-y",
        "--before=2026-10-15T00:00:00Z",
        "mcp-remote@0.1.38",
        "http://127.0.0.1:3001/mcp",
        "--header",
        "Authorization: Bearer ars0n_mcp_YOUR_TOKEN"
      ]
    }
  }
}
```

> [!WARNING]
> **Keep both version pins when using `mcp-remote`.** Because `npx` runs on your host outside Docker, keep both `mcp-remote@0.1.38` and `--before=2026-10-15T00:00:00Z`. If your `~/.npmrc` sets `min-release-age`, add `"--userconfig=/path/to/empty-npmrc"` to `args` because npm 11.10+ rejects combining `min-release-age` and `--before`.

## Check that it worked

1. Restart or reload your AI client so it picks up the new MCP configuration.
2. Confirm the client lists the Ars0n Framework tools (`163` tools when connected).
3. Run a read-only call such as `list_targets` or `search_docs` to verify authentication succeeds.

## If something goes wrong

- **`401 Unauthorized`:** Check that the `Authorization: Bearer ars0n_mcp_...` header is present and has no extra whitespace, or complete OAuth 2.1 login on HTTPS.
- **`Host` header rejected (`403`):** `MCP_ALLOWED_HOSTS` defaults to `localhost,127.0.0.1,[::1],mcp-server`. Use `127.0.0.1` locally or set `ARS0N_DOMAIN` in production.
- **SSE connection drops behind Cloudflare:** Cloudflare enforces a 100-second idle timeout on proxied connections. Switch to Streamable HTTP (`/mcp`) or use DNS-only mode for a dedicated hunting VPS.
- See [An assistant cannot connect](../fix/an-assistant-cannot-connect.md).

## Related pages

- [Connect Claude Code](./connect-claude-code.md)
- [Choose what it may do](./choose-what-it-may-do.md)
- [MCP server](../reference/mcp-server.md)
- [An assistant cannot connect](../fix/an-assistant-cannot-connect.md)
