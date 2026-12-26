---
title: Confirming a Redirect and Confirming a Forged Request
type: lesson
summary: These two findings are confirmed in completely different ways.
---

These two findings are confirmed in completely different ways. A redirect is confirmed by reading a response header; SSRF is confirmed by something arriving at a host you control. Mixing them up is how a low-severity finding gets reported as critical.

## Confirming an Open Redirect

Send the request without following redirects and read the Location header. If it points at your chosen external destination, that is the finding, and the raw response is the evidence. Following redirects automatically hides exactly the thing you are trying to see, which is why a confirmation request should be sent with redirect following turned off.

Be careful about what the destination actually is. A Location header pointing back at the application's own domain is not an open redirect, no matter how much attacker-controlled text is in the path. What makes it a finding is that the caller controls where the browser ends up going, which means a different origin.

When assessing severity, look for the chain. An open redirect on a plain marketing page is minor. The same bug on a parameter that a login or OAuth flow uses to decide where to send the user afterwards is how tokens get stolen, and that is a different report entirely.

### Key points

- Turn off redirect following, then read the Location header
- The destination must be a different origin to count
- Raw response headers are the evidence
- Severity comes from where the parameter is used, especially in auth flows

## Confirming SSRF

The proof is a request arriving at infrastructure you control, from the target. Use a unique subdomain or path per test so you can attribute it, and record the source address, the timestamp, and the full request that arrived. That source address is often interesting in its own right, since it can reveal internal ranges or the cloud provider.

A DNS lookup alone is weaker evidence than a full HTTP request, because some environments resolve names without fetching. It still demonstrates the name reached a resolver on the target's side, which is worth reporting, but say which one you observed rather than describing both as the same thing.

For blind cases, the response body is usually useless and the callback is everything. That means an unreachable collector turns every blind SSRF into a silent clean result, so test that the collector is reachable before you conclude a target is not vulnerable.

### Key points

- A callback from the target's infrastructure is the proof
- Use a unique identifier per vector for attribution
- A DNS lookup is weaker than a full HTTP request; say which you saw
- An unreachable collector makes every blind case report clean

## Practical tips

- Send confirmation requests with redirect following disabled
- Use a unique callback hostname per vector
- Record the callback source address, which often exposes internal infrastructure
- Verify the collector is reachable before trusting a clean blind result
- Check whether the redirect parameter is used in an authentication flow before setting severity
- Keep the raw response headers; a screenshot of a browser landing page proves less

## Further reading

- [PortSwigger - Blind SSRF](https://portswigger.net/web-security/ssrf/blind): Detecting and exploiting SSRF with no response to read
- [OWASP WSTG - Testing for Client-Side URL Redirect](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/11-Client-side_Testing/04-Testing_for_Client-side_URL_Redirect): The redirect side, done methodically
