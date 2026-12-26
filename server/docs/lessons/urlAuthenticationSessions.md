---
title: Session Tokens - Keeping the Scan Logged In
type: lesson
summary: Session tokens are what every other tool in this workflow actually sends.
---

Session tokens are what every other tool in this workflow actually sends. This lesson covers what a token really is, why a valid token can still fail, and how to tell a genuine clean result from a scan that spent an hour talking to a login page.

## What Carries Your Identity

Identity travels in one of a few places: a session cookie, an Authorization header carrying a bearer token or JWT, a custom header the application invented, or occasionally a query parameter. Knowing which one actually decides who you are matters, because a response usually sets several cookies and only one of them is the session.

The quickest way to find out is to remove one at a time and re-send an authenticated request. The one whose removal logs you out is the session. The rest are analytics, preferences, load-balancer routing, or CSRF material.

That test also tells you something useful about the application. If removing the CSRF cookie does not break a state-changing request, you have found a CSRF issue before you have run a single tool.

### Key points

- Several cookies come back on login; usually one is the session
- Remove one at a time and re-send to find which is which
- Bearer tokens and JWTs live in the Authorization header, not the cookie jar
- A JWT is readable by anyone: decode it and see what the server is trusting

## Why a Valid Token Can Still Fail

A token that works perfectly in your browser can be rejected by the target when a tool sends it, and the reason is often infrastructure rather than the application. Load-balanced deployments frequently keep session state on a specific backend and use a companion routing cookie to send you back to it. Send the session cookie without the routing cookie and you land on a different backend that has never heard of your session.

The symptom is confusing: the token is genuinely valid, the login is genuinely current, and the target still answers as if you were anonymous. During this project exactly that produced a session that read as not honoured while the same credentials worked fine in a browser, because the AWS load balancer's companion cookie was not being sent alongside the session.

Other causes worth knowing: the application binds the session to the User-Agent or IP that created it, the token is single-use and rotates on each request, or a WAF is stripping the header before the application ever sees it.

### Key points

- Send every cookie the browser sends, not just the one you think is the session
- Load balancers use companion routing cookies that are easy to drop and fatal to omit
- Some applications bind a session to the User-Agent, so changing it logs you out
- A valid token plus an anonymous response is an infrastructure clue, not a dead end

## Practical tips

- Check the Active count before every scan; a full token list with zero active is the danger state
- Send the whole cookie jar rather than hand-picking the one cookie you believe matters
- If a tool lets you set a session-check pattern, point it at a string that only appears when logged in
- Prefer a string like a username or a logout link as the marker, not something on every page
- Refresh the session between long scans rather than hoping one token survives all of them
- When a scan returns zero findings, re-run the session check before you write anything down

## Further reading

- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html): How sessions should be issued, stored, and expired
- [PortSwigger - JWT Attacks](https://portswigger.net/web-security/jwt): What to look for once you can read the token you are holding
