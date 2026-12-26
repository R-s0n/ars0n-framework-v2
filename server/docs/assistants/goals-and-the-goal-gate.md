---
title: Goals and the goal gate
type: concept
summary: Why active tools wait for a goal.
---

## What it is

The **operator goal gate** (`GOAL_GATE`) is a guardrail in the Ars0n Framework MCP server that holds active hunting and scanning tools until you (or your assistant) record a concrete, proof-of-concept-backed goal for the current target.

`GOAL_GATE` is enabled by default (`GOAL_GATE=on`).

## Why it matters

Without an explicit objective, an autonomous AI assistant tends to spray noisy active scans across every endpoint it sees, wasting rate-limit budget, burning context window tokens, and producing shallow checklists instead of real vulnerabilities.

Requiring a clear goal first forces the assistant to:

1. Understand the target's attack surface and scope before sending active attack payloads.
2. State what hypothesis it is testing (for example, testing tenant isolation on `/api/v2/invoices/{id}` between two accounts, or checking for blind SSRF on the PDF export endpoint).
3. Stay aligned with the methodology and context budget as it hands off work between agent roles.

## How it works in the app

The MCP guidance layer pairs four mechanisms together:

- **Operator Goal Gate (`GOAL_GATE` / `manage_goals`):** Read-only discovery, documentation (`search_docs`, `read_docs`), Knowledge base queries, and planning tools remain available immediately. Before launching active hunting tools, the assistant records an active target goal via `manage_goals` (or you set one in the target workspace).
- **20 Agent Roles (`manage_agent_roles`):** Structured role cards covering recon, mapping, scanning, bypass, analysis, and support. Each role defines advisory tool boundaries, entry and exit criteria, a measurable definition of done, and handoffs to the next role. See [Agent roles](./agent-roles.md).
- **Context Budget (`manage_context`):** Tracks character output across tiers so long hunts stay sharp. When `CONTEXT_STRATEGY_GATE=on`, disposable strategy-tier hints are cleared automatically when the assistant changes strategy.
- **Methodology & Playbooks:** Tools like `whats_next`, `get_methodology`, `get_attack_playbook`, `get_session_refresh_playbook`, and `search_knowledge_base` ground the assistant in actual scan state instead of generic guesses.

If you intentionally want to turn the gate off in a local lab, set `GOAL_GATE=off` in your `mcp-server` environment configuration. See [Environment variables](../reference/environment-variables.md).

## Related pages

- [Agent roles](./agent-roles.md)
- [Assistant tool reference](./assistant-tool-reference.md)
- [Let an AI assistant do your recon](../tutorials/let-an-ai-assistant-do-your-recon.md)
- [Environment variables](../reference/environment-variables.md)
