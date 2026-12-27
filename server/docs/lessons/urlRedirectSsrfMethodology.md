---
title: Open Redirect and SSRF - Who Makes the Request
type: lesson
summary: These two are grouped because they start from the same input, a parameter holding a URL, and diverge on who follows it.
---

These two are grouped because they start from the same input, a parameter holding a URL, and diverge on who follows it. If the browser follows it you have an open redirect. If the server follows it you have server-side request forgery, which is a far more serious problem.

## The Same Parameter, Two Very Different Bugs

An open redirect sends the user's browser somewhere you chose. On its own the impact is modest and many programs treat it as low severity or informational. It becomes serious in combination: stealing an OAuth code or token through a redirect_uri, making a phishing link that starts on the real domain, or chaining into a more damaging flow.

SSRF means the server fetches a URL you supplied. That matters because the server sits somewhere you do not: inside the network, able to reach internal services, administrative interfaces, and on cloud platforms the instance metadata endpoint that hands out credentials. The same parameter that produced a low-severity redirect can produce a critical finding if it is the server that follows it.

So the first question for any URL-shaped parameter is which of the two you are looking at. A redirect response tells you the browser was sent; a callback arriving at your collector from the target's infrastructure tells you the server went.

### Key points

- Open redirect moves the browser; SSRF moves the server
- Redirect impact comes from chaining, especially with OAuth
- SSRF reaches internal services and cloud metadata
- Determine which one you have before assessing severity

## Where URL Parameters Hide

The obvious names are url, redirect, next, return, returnUrl, callback, continue, dest, destination, and redirect_uri. Beyond names, look for features that inherently take a URL: webhooks, link previews, avatar or image import by URL, PDF generation from a page, RSS or feed readers, integrations, and any health check or connectivity test.

Import and preview features are the richest SSRF surface because fetching a remote URL is their entire purpose, and the developer's mental model is that the URL is a document rather than an instruction to make a request from inside the network.

Do not stop at the query string. URL-shaped values arrive in JSON bodies, in headers, and occasionally in path segments, and the body cases are frequently less well validated than the query ones because they were added later.

### Key points

- Look past the obvious names to features that fetch a URL by design
- Webhooks, previews, imports, and PDF generation are prime SSRF surface
- JSON bodies are often less validated than query strings
- A URL in a header is worth testing too

## Practical tips

- Set up an out-of-band collector before you start; most SSRF is blind
- Watch whether the redirect target appears in a Location header or is fetched server-side
- Test the cloud metadata address where the program permits it, since it is the highest-impact case
- Try alternative encodings and formats when a plain external URL is blocked
- For redirects, check whether protocol-relative or scheme-changed URLs survive filtering
- Record the source address of any callback, since it often exposes internal infrastructure

## Further reading

- [PortSwigger - Server-Side Request Forgery](https://portswigger.net/web-security/ssrf): SSRF including blind cases and filter bypasses
- [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html): The defences, which map directly onto the bypasses worth trying
