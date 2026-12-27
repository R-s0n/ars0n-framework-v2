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

### Load only some of the tools

Some assistants load the text of every tool at the start, about 100,000 tokens. You can add `?tools=` with one of these names to the address, for example `http://127.0.0.1:3001/mcp?tools=wildcard`.

| Name | Tools | Characters | For |
| --- | --- | --- | --- |
| `core` | 53 | 64,000 | Targets, scans, results, goals, notes, the knowledge base and these docs. |
| `wildcard` | 65 | 77,000 | `core` and the tools for Wildcard targets. |
| `company` | 75 | 92,000 | `core` and the tools for Company targets. |
| `url` | 130 | 355,000 | `core` and the tools for URL targets, such as attack vectors, logins and the repeater. |
| `all` | 163 | 405,000 | Everything, also the tools for settings and exports. This is what you get without `?tools=`. |

Four characters are about one token. A tool outside the set cannot be called by name either. To change the set, change the address and connect again.

## Sessions

A session that nobody uses for two hours is closed. The assistant connects again by itself.

## Related pages

- [Connect Claude Code](../assistants/connect-claude-code.md)
- [Choose what it may do](../assistants/choose-what-it-may-do.md)
