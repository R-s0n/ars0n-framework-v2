---
title: MCP server
type: reference
summary: Address, tokens and limits.
---

## The list

<!-- generated:mcp-server-settings -->
| Item | Value | Notes |
| --- | --- | --- |
| Streamable HTTP endpoint | `http://127.0.0.1:3001/mcp` | Primary MCP transport for modern assistants. |
| Legacy SSE endpoint | `http://127.0.0.1:3001/sse` | Optional transport controlled by `MCP_ENABLE_LEGACY_SSE`. |
| Registered MCP tools | **163** | Includes `search_docs` and `read_docs`. |
| Registered agent roles | **20** | Managed via `manage_agent_roles`. |
| Required authentication | Bearer token or OAuth 2.1 | Enforced by `docker/mcp-server/src/security.js` on every request. |
<!-- /generated -->

## Notes

Create scoped API tokens (`mcp:read`, `mcp:hunt`, `mcp:secrets`) under **Account security**, **API tokens**.

An admin can change these under **Settings**, **MCP server**. A change takes effect within ten seconds.

- **MCP server enabled:** When it is off, every request from an assistant is refused. The app itself keeps working.
- **Results per query:** How many rows a tool returns when the assistant does not ask for a number.
- **Length of scan output, in characters:** How much of a long scan output a tool returns when the assistant does not ask for a length.

A session that nobody uses for two hours is closed. The assistant connects again by itself.

## Related pages

- [Connect Claude Code](../assistants/connect-claude-code.md)
- [Choose what it may do](../assistants/choose-what-it-may-do.md)
