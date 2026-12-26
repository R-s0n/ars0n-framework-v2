---
title: Authentication - Why Testing Logged In Changes Everything
type: lesson
summary: Almost every interesting feature in an application sits behind a login.
---

Almost every interesting feature in an application sits behind a login. If your tools test as an anonymous visitor, they test the login wall and nothing else. This section is where you give the framework a real session so the rest of the workflow runs as a user who is allowed in.

## The Attack Surface Behind the Login

An anonymous crawl of a typical application reaches the marketing pages, the login form, the password reset flow, and very little else. The account settings, the order history, the file uploads, the admin panel, and the API that drives all of them are invisible. That invisible portion is usually the large majority of the application, and it is where the high-value bugs live.

Authenticated testing is therefore not an optimisation, it is the difference between testing a small fraction of the target and testing the target. Broken access control, IDOR, business-logic flaws, and privilege escalation are all defined in terms of an authenticated identity: you cannot find a bug about what user A may do to user B's data if you are not logged in as either of them.

This is also why programs that provide test credentials expect you to use them. A report that only covers the unauthenticated surface is a report about the smallest and most heavily reviewed part of the application.

### Key points

- Most of an application's functionality is only reachable with a session
- Access-control bug classes are defined in terms of an authenticated identity
- An unauthenticated scan of an authenticated app mostly tests the login page
- Two accounts are better than one: many bugs are only visible as A acting on B

## The Failure Mode That Looks Like Good News

When a session expires mid-scan, most security tools do not stop. They keep sending payloads, keep receiving the login page or a 302 back to it, keep seeing no evidence of injection, and keep recording every vector as clean. The scan finishes early, reports zero findings, and looks like a target with no bugs.

This is the single most expensive failure in automated web testing, because a false clean is invisible. A crash is loud and gets fixed; a silent clean gets believed. During this project a scanner reported 53 attack vectors as free of cross-site scripting against an application whose own documentation lists four separate XSS vulnerabilities, purely because its session marker stopped matching partway through.

The defences are the counts on this card and the session checks the framework runs during a scan. Active tokens is the number that matters: a long list of session tokens with zero active is exactly the state that produces a page of confident, worthless clean results.

### Key points

- Tools rarely detect that they have been logged out; they just find nothing
- A scan that finishes suspiciously fast with zero findings is a session problem until proven otherwise
- Watch the Active count, not the total token count
- Re-check the session before you believe a clean result, not after you report it

## Practical tips

- Capture the session before you launch any scan, not after the first one comes back empty
- Get two accounts at the same privilege level if the program allows it, so you can test A against B
- Note which cookie or header actually carries the identity; there are usually several and only one matters
- If a scan finishes far faster than expected, check the session before you read the results
- Log in again by hand after a long scan and confirm you are still authenticated
- Never use a real customer's credentials, only accounts the program has given you or that you created for testing

## Further reading

- [OWASP WSTG - Authentication Testing](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/04-Authentication_Testing/): The full catalogue of authentication test cases
- [OWASP WSTG - Session Management Testing](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/06-Session_Management_Testing/): How sessions are issued, carried, and broken
