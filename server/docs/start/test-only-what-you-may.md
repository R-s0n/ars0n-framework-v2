---
title: Test only what you may
type: concept
summary: Permission, scope, and the settings that keep you inside it.
---

## What it is

Ars0n Framework runs real network probes, web crawlers, fuzzers, and active vulnerability scanners. You may only point it at assets you own or have explicit written permission to test, such as an active bug bounty program or a signed engagement.

> [!WARNING]
> **Authorization is your responsibility.** Running active scans against systems without permission can violate computer misuse laws and program rules. Always read the target program's scope, rate limits, and required headers before you start a scan.

## Why it matters

Automated tools send traffic quickly. Without clear boundaries, a single wildcard crawl or recursive scanner can wander onto out-of-scope subdomains, third-party SaaS providers, or production endpoints that a program explicitly forbids.

Following a program's rules also protects your standing as a researcher:

- **Stay inside scope:** Avoid testing domains, paths, or environments listed as out of scope.
- **Respect traffic limits:** Some programs require a hard requests-per-second cap or ban automated scanners on specific hosts.
- **Identify your traffic when asked:** Many bug bounty programs require a custom request header (such as `X-Bug-Bounty: your-handle`) or a specific user agent.
- **Follow responsible disclosure:** Report valid bugs only through the program's authorized channel and never exfiltrate sensitive customer data beyond minimal proof of concept.

## How it works in the app

Ars0n Framework gives you several built-in guardrails to keep scans inside your permission boundary:

- **One host to start with:** A URL target covers its own host. Tools request another host only after you opened a page there while recording, or allowed it. Hosts that were only found wait for you. See [What a URL target covers](../guides/set-scope-rules.md#what-a-url-target-covers).
- **Scope rules:** Deny the hosts and paths you must not touch before you start a scan. Every tool, the browser extension and the session keeper follow these rules, and rules on a Company or Wildcard also apply to the targets below it. See [Set scope rules](../guides/set-scope-rules.md).
- **Rate limits:** Lower global or per-tool request rates in **Settings > Rate limits**, or run the [Routing and WAF probe](../tools/routing-and-waf-probe.md) first to find a safe speed. See [Slow down or speed up](../guides/slow-down-or-speed-up.md).
- **Custom HTTP headers:** Configure required program attribution headers and user-agent strings once in **Settings > Custom HTTP**. The session keeper attaches attribution headers only to in-scope app hosts and never leaks them to third-party identity providers. See [Send your own headers](../guides/send-your-own-headers.md).
- **Private-IP and cloud metadata blocking:** By default, the API and session keeper block loopback, RFC1918 private addresses, and cloud metadata (`169.254.169.254`) so targets cannot trick your own scanners into hitting internal infrastructure.
- **Operator goal gate (`GOAL_GATE`):** When using an AI assistant over MCP, active scanning tools wait until you define an explicit target goal.
- **An assistant has to ask:** An AI assistant gets a refusal the first time it tries to open a host or a whole domain for the tools. It has to ask you and wait for your yes. See [What an assistant can do](../assistants/what-an-assistant-can-do.md).

## Related pages

- [Set scope rules](../guides/set-scope-rules.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)
- [Send your own headers](../guides/send-your-own-headers.md)
- [What leaves your computer](../security/what-leaves-your-computer.md)
