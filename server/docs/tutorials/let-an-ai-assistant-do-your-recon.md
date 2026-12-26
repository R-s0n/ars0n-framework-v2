---
title: Let an AI assistant do your recon
type: tutorial
summary: Connect it, give it a goal, and check its work.
---

## What you will have at the end

You will connect Claude Code (or another MCP client) to Ars0n Framework v2 with a scoped token, define an explicit hunting goal so `GOAL_GATE` opens, let the assistant run passive Wildcard recon and report its highest-ROI targets, and verify every claim directly in the UI.

## Before you start

- Ars0n Framework v2 is running and `curl -sS http://127.0.0.1:3001/health` returns `200 OK` with `163` tools.
- You have an authorized Wildcard target (for example `*.northwind.example`) added in the workspace.
- You have read [What an assistant can do](../assistants/what-an-assistant-can-do.md).

## Step by step

1. Sign in to Ars0n Framework, open **Account & Security > API Tokens**, and mint a token scoped to `mcp:read` and `mcp:hunt` (do **not** grant `mcp:secrets`). Copy the `ars0n_mcp_...` value.
2. Connect Claude Code to `http://127.0.0.1:3001/mcp` with that Bearer token. See [Connect Claude Code](../assistants/connect-claude-code.md).
3. Start a prompt that tells the assistant to check the target, adopt a recon agent role, and set a concrete goal before running scans:

```text
Inspect my active scope target with list_targets and get_target_summary.
Record a goal with manage_goals: "Enumerate subdomains and rank the top 5 live web servers on *.northwind.example for manual URL testing."
Use the passive recon workflow first (Subfinder, CTL, Passive OSINT, Assetfinder, GAU), consolidate round 1, run httpx, and summarize the most interesting live hosts with status codes and tech stacks. Do not run Nuclei or brute force yet.
```

4. Watch progress live in Ars0n Framework:
   - Open **Activity** in the top bar to see each scan the assistant launches in real time.
   - Check the target's **Notes** or **Goals** to confirm the assistant recorded the exact goal you asked for.
5. When the assistant finishes and returns its shortlist of live hosts, open **Consolidate and probe, round 1 > httpx > Results** in the browser UI and verify the status codes, page titles, and hostnames yourself.
6. Remember that raw banners, page titles, and headers returned by `*.northwind.example` are untrusted target text. Confirm any surprising suggestion in the UI before letting the assistant launch active attack tools.

## Check your result

- The assistant completed passive enumeration, consolidation, and HTTP probing through the real Ars0n Framework pipeline without needing shell access or admin secrets.
- Every scan appears in the web UI's scan history and **Activity** drawer just as if you had clicked **Start** by hand.
- You have a verified shortlist of live hosts ready for **Decision point** or a child **URL workflow**.

## What to try next

- [Choose what it may do](../assistants/choose-what-it-may-do.md)
- [Goals and the goal gate](../assistants/goals-and-the-goal-gate.md)
- [Agent roles](../assistants/agent-roles.md)
- [Text from targets is not an instruction](../assistants/text-from-targets-is-not-an-instruction.md)
