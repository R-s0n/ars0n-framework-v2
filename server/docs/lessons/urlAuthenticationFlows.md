---
title: Auth Flows - Recording and Replaying a Login
type: lesson
summary: An auth flow is the recorded sequence of requests that turns credentials into a session.
---

An auth flow is the recorded sequence of requests that turns credentials into a session. Storing the flow rather than just the resulting token is what lets the framework mint a fresh session when the old one dies, instead of quietly testing a login wall for the next three hours.

## A Token Is a Snapshot, a Flow Is a Recipe

If you paste a session cookie into a scanner, you have given it a snapshot that is already ageing. Sessions expire on a timer, on idle, on a new login elsewhere, on a deploy, and sometimes for no visible reason at all. When that snapshot goes stale the scanner has no way to get another one.

An auth flow is the recipe instead: the exact requests, in order, that produce a session. Typically that is a GET of the login page to pick up a CSRF token and a session cookie, then a POST of the credentials plus that token, then whatever redirect the application uses to hand you the authenticated session. Record it once and the framework can run it again whenever it needs to.

Because each stored token is tied to the flow that produced it, refreshing is a single action rather than a manual re-login and a round of copy and paste into every tool's configuration.

### Key points

- Tokens expire; the flow that makes them does not
- A flow is usually three requests: fetch the form, post credentials, follow the redirect
- CSRF tokens and initial cookies must be carried between the steps of the flow
- Tying a token to its flow is what makes automatic refresh possible

## Recorded Versus Manual Flows

Recording with the browser extension is the accurate option: you log in normally and the extension captures exactly what the browser sent, including headers you would never have thought to copy, the precise body encoding, and any intermediate redirect. For anything involving JavaScript, multi-step logins, or single sign-on, recording is the only realistic approach.

Writing the flow by hand is the precise option: you spell out each request yourself. It is the right choice for a simple form login or an API that takes a JSON body and returns a bearer token, and it is far easier to read and adjust later.

Whichever you use, replay the flow before you rely on it. A flow that has never been replayed is an assumption. Replaying it once tells you the steps are complete, the extraction of the token works, and the resulting session is genuinely authenticated.

### Key points

- Record when the login involves JavaScript, SSO, or several steps
- Write it by hand when it is a simple form post or a token API
- Replay every flow at least once before trusting it in a scan
- Check the replay lands on authenticated content, not the login page again

## Practical tips

- Replay a new flow immediately, and confirm the response is authenticated content rather than the form
- Watch for a CSRF token that must be read from step one and posted in step two; that is the most common reason a hand-written flow fails
- Some applications rotate the session cookie on login, so capture the cookie from the response, not the request
- If the application uses SSO, record rather than hand-write; the redirect chain is longer than it looks
- Keep one flow per account so you can test one user acting on another user's data
- Re-record the flow after the target deploys; login forms change more often than you would expect

## Further reading

- [OWASP WSTG - Testing for Bypassing Authentication Schema](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/04-Authentication_Testing/04-Testing_for_Bypassing_Authentication_Schema): What the login flow itself can get wrong
- [PortSwigger - Authentication Vulnerabilities](https://portswigger.net/web-security/authentication): Free labs covering the common authentication flaws
