---
title: Cross-Site Scripting - What You Are Actually Looking For
type: lesson
summary: XSS is the ability to run your JavaScript in someone else's browser session on the target's origin.
---

XSS is the ability to run your JavaScript in someone else's browser session on the target's origin. This section runs three tools that look for it in three different ways, and understanding the difference between them is what stops you reporting a reflection as a vulnerability.

## Reflection Is Not Execution

The most common mistake in XSS testing is treating an echo as a finding. If you send a payload and see it come back in the response body, you have proved the application reflects input. You have not proved a browser will execute it. The same string is inert inside an attribute value, inside a JavaScript string literal, inside a comment, or when the characters that matter have been encoded.

What makes it a vulnerability is context: your input landing somewhere the browser will parse as code, with the characters that break out of the surrounding syntax surviving intact. That is why the framework records an insertion point and a context for each finding rather than just a match.

The practical consequence is that every reflection-based finding needs one more step before you believe it. Open it in a real browser and see whether the script actually runs. That step takes ten seconds and it is the difference between a valid report and a duplicate-closed-as-informative.

### Key points

- Seeing your payload in the response only proves reflection
- Context decides whether reflection becomes execution
- Encoding of quotes and angle brackets is usually what kills a payload
- Confirm in a browser before reporting anything reflection-based

## The Three Shapes of XSS

Reflected XSS travels in the request and comes straight back in the response, so exploiting it means getting the victim to make that request. It is the easiest to find and the weakest by itself, since it needs a delivery mechanism.

Stored XSS is written to the server and served to whoever loads the affected page later. It is the most valuable because it needs no delivery: the victim simply uses the application normally. It is also the hardest to test responsibly, because the payload persists and can reach real users, so keep stored payloads inert and clean up after yourself.

DOM-based XSS never involves the server's response body at all. Client-side JavaScript reads something attacker-controlled, often the URL fragment, and writes it into a dangerous sink. Because the payload can live after the hash and never reach the server, server-side scanners are blind to it, which is why this section includes a tool that drives a real browser.

### Key points

- Reflected needs delivery; stored does not, which is why stored is worth more
- DOM-based happens entirely in the browser and can bypass server-side detection
- A fragment payload may never appear in any server log or response
- Keep stored payloads harmless; real users can hit them

## Practical tips

- Prove execution in a browser rather than trusting a reflection match
- Use a distinctive marker string first to find where input lands, then craft the payload for that context
- For stored XSS use something inert that proves execution without disrupting the application
- Check the URL fragment for DOM XSS; it never reaches the server
- A payload blocked by a WAF is not the same as an application that encodes properly
- Look for the sink, not just the source: document.write, innerHTML, and eval are where it lands

## Further reading

- [PortSwigger - Cross-Site Scripting](https://portswigger.net/web-security/cross-site-scripting): The most complete free XSS material, with labs for each context
- [OWASP XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): The defences, which tells you exactly what you are trying to defeat
