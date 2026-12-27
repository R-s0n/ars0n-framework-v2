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

## Related pages

- [Connect Claude Code](../assistants/connect-claude-code.md)
- [Choose what it may do](../assistants/choose-what-it-may-do.md)
