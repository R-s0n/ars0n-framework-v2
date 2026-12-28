---
title: Watch an assistant work
type: how-to
summary: AI mode shows every step an assistant takes, the scans it starts and the results coming in.
---

## Before you start

- Connect an assistant first. See [Connect Claude Code](./connect-claude-code.md).
- You see the steps of your own assistants, and those of teammates on targets you may open. Admins see every step.

## Steps

1. Click **AI mode** in the top bar. The whole window switches to the live view.
2. Ask your assistant to do something, for example "look at my active target and tell me what to run next".
3. Watch the page. It updates by itself:
   - **Steps** lists every tool call, newest first, with the target, the time it took and the reason when it failed. A change of the scope names the host, the rule or the domain and what was decided.
   - **Running scans** shows what the assistant and you have started, with progress and **Cancel**.
   - The numbers at the top right count the results of the target it is working on, and how many are new since you opened the page.
   - **Just finished** links to the full history.
4. Click **Full screen** if you want it on a second monitor. **Exit** brings you back to where you were.

Switch on **Open when an assistant starts** and AI mode opens by itself the next time an assistant begins to work. The setting belongs to this browser.

## Check that it worked

Ask the assistant to call `list_targets`. A new step appears within a few seconds.

## If something goes wrong

- **"No assistant has used the framework yet":** The assistant is not connected yet, or it has not called a tool. See [An assistant cannot connect](../fix/an-assistant-cannot-connect.md).
- **The assistant answers but no step appears:** It answered from memory and called no tool. Tell it to use the Ars0n Framework tools.
- **A step says "Nothing was changed. The assistant has to ask you first.":** The assistant wants to open a host, a domain or a rule for the tools. Answer it in your chat with the assistant. Say yes only if your program covers it.
- **"Couldn't reach the server":** The page keeps trying and catches up when the server is back.

> [!NOTE]
> Steps are stored without secrets. Tokens, cookies, passwords and request bodies are never written to this list.

## Related pages

- [What an assistant can do](./what-an-assistant-can-do.md)
- [Goals and the goal gate](./goals-and-the-goal-gate.md)
- [Run, stop and check a scan](../guides/run-stop-and-check-a-scan.md)
