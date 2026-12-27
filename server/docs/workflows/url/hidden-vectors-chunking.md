---
title: Hidden vectors: chunking
type: step
summary: Find hidden parameters in chunks.
---

## What this step is for

Find hidden parameters by sending candidate names in chunks.

## What it needs

Validated endpoints from [Target URL endpoints](./endpoints.md).

## Do this

1. Review the requirements and configure any needed options on the cards in **Hidden vectors: chunking**.
2. Start the tools (**Arjun**, **x8**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [Arjun](../../tools/arjun.md): Hidden parameter discovery in chunks.
- [x8](../../tools/x8.md): Hidden parameter discovery with multiple passes.

## What comes next

- [Consolidate attack vectors](./attack-vectors.md): Turn endpoints into a ranked list of inputs to attack.

## Questions

### What stage of the methodology are we at, and why do hidden parameters matter so much?

We're in the Parameter Enumeration phase. We have a list of endpoints; now we discover the hidden input parameters each one secretly accepts. Applications frequently support parameters that aren't shown in any form, link, or documentation - the backend still reads them, it just doesn't advertise them.

Hidden parameters matter because a parameter the developer forgot to secure - or didn't expect anyone to find - is exactly where bugs live. A hidden debug=true that enables verbose errors, an admin=1 that unlocks privileged behavior, an internal id or redirect parameter that isn't validated because 'nobody knows it's there' - these are classic high-impact findings.

Every parameter is an input, and every input is a potential injection or logic-flaw point. Finding parameters the developer didn't mean to expose dramatically widens the attack surface of each endpoint - a single URL with three hidden parameters is really four things to test, not one.

[Go deeper](../../lessons/urlParameterMethodology.md)

### How do Arjun and x8 discover hidden parameters differently?

Both work by the same core idea: send the endpoint many candidate parameter names from a wordlist and watch for a change in the response. If adding ?debug=xyz changes the response - different length, different status, reflected value, different behavior - that parameter is probably real and processed by the backend.

Arjun is a fast, accurate Python tool that's smart about this diffing: it sends parameters in chunks, establishes a stable baseline, and reports the names that genuinely affect the response. It handles GET, POST, JSON, and XML bodies and is a great default choice.

x8 is a high-accuracy Rust tool that excels at precise response comparison and can inject parameters into the query string, body, or headers. It's particularly good at cutting through noise on responses that change slightly on their own, and it verifies its findings to reduce false positives.

Running both is worthwhile because they use different wordlists and diffing strategies, so each can surface parameters the other misses.

[Go deeper](../../lessons/urlParameterTools.md)

### How do I turn a discovered parameter into an actual vulnerability?

A discovered parameter is a lead, not a bug. Once you know an endpoint accepts, say, a hidden user_id or file or url parameter, you test it like any other input - but now you're testing an input the developer probably never hardened, which raises your odds considerably.

Match the parameter to a vulnerability class by what it looks like it does. A parameter naming an object (id, user, account, order) invites IDOR - try other users' values. One taking a URL (url, redirect, next, callback) invites SSRF and open redirect. One taking a file or path invites path traversal. One that reflects into the page invites XSS. One in a database-driven feature invites SQL/NoSQL injection.

Also test for behavior-changing parameters, not just injection: debug, test, admin, is_admin, role, preview, and similar names can unlock hidden functionality, verbose errors, or privileged views when set to true/1. These 'magic parameters' are pure logic bugs and often high impact.

Feed confirmed parameters back into your proxy and test them manually and deliberately. Parameter discovery's job is to hand you inputs the application didn't want you to know about; your job is to try each one against the vulnerability class it suggests.

[Go deeper](../../lessons/urlParameterExploitation.md)
