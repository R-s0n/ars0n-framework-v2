---
title: What an assistant can do
type: concept
summary: Read results, start scans, and where it has to stop.
---

## What it is

Ars0n Framework v2 includes a built-in Model Context Protocol (MCP) server (`docker/mcp-server`) exposing **163 tools**, **20 methodology-anchored agent roles**, a vendored bug bounty Knowledge base, built-in app documentation (`search_docs` and `read_docs`), per-class attack playbooks, and an operator goal gate (`GOAL_GATE`).

Any MCP-capable AI assistant (such as Claude Code, Antigravity, Cursor, or Claude Desktop) can connect over Streamable HTTP (`/mcp`) or legacy SSE (`/sse`) and work inside the same workspace you see in your browser.

## Why it matters

LLMs shine at turning messy recon outputs into structured priorities and coordinating multi-step workflows, while dedicated scanners handle fast, repetitive probing and you supply human judgment. Giving an assistant direct access to your real database, scope targets, and scanners removes copy-pasting without handing over unrestricted shell access.

Every assistant connection stays inside strict boundaries:

- **Authentication is always required.** Even on `http://127.0.0.1:3001`, unauthenticated requests are refused with `401 Unauthorized`. Assistants must authenticate with OAuth 2.1 or a scoped `ars0n_mcp_...` Bearer token.
- **Least-privilege scopes.** You decide whether a token can only read (`mcp:read`), also run scans and modify targets (`mcp:hunt`), or touch admin settings and keys (`mcp:secrets`).
- **Per-target RBAC.** An assistant can only see or modify targets that its signed-in user is allowed to access.
- **It asks before tools reach more.** When an assistant wants to allow a host, include a whole domain, add an allow rule or lift an exclusion, the first call changes nothing. The answer names what the change opens, and tells the assistant to ask you and wait for your yes. The framework cannot see what you answered, so look at the steps in [AI mode](./watch-an-assistant-work.md): each change names the host, the rule or the domain. An assistant can shut out a host without asking. Pages that it records itself never put a host in scope.
- **Database isolation.** The MCP server connects to PostgreSQL using a dedicated read-only role (`ars0n_mcp_ro`) with zero access to `users`, `api_tokens`, `api_keys`, `framework_secrets`, `user_settings`, or captured credentials.
- **Prompt-injection fencing.** Raw target responses are wrapped with an untrusted-data boundary so hostile page text cannot hijack the assistant.
- **Operator goal gate (`GOAL_GATE`).** Active hunting tools stay blocked until a PoC-backed goal is recorded for the target.

## How it works in the app

1. The `mcp-server` container starts automatically with the default stack on `127.0.0.1:3001` (or behind Caddy HTTPS on `https://your-domain.example/mcp` in production).
2. You connect your assistant using OAuth 2.1 or a scoped `ars0n_mcp_...` token created under **Account security > Tokens** (or **Settings > MCP server**).
3. You can check live server health and registered tool count at any time:

```bash
curl -sS http://127.0.0.1:3001/health
```

The response reports the current version, enabled transports, and the runtime tool count (`163`).

## Related pages

- [Connect Claude Code](./connect-claude-code.md)
- [Connect another assistant](./connect-another-assistant.md)
- [Choose what it may do](./choose-what-it-may-do.md)
- [Goals and the goal gate](./goals-and-the-goal-gate.md)
- [Assistant tool reference](./assistant-tool-reference.md)
