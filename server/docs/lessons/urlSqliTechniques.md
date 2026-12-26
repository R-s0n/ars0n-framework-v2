---
title: Reading the Technique Behind a SQL Injection Finding
type: lesson
summary: Every SQL injection finding names a technique, and that name tells you what was proved, how to reproduce it by hand, and how severe the finding actually is.
---

Every SQL injection finding names a technique, and that name tells you what was proved, how to reproduce it by hand, and how severe the finding actually is. This is how to read them.

## The Five Techniques

Boolean-based blind injects a condition and watches whether the page changes between a true and a false version. It proves the query is under your control but returns no data directly; extracting anything means asking one yes-or-no question at a time. To reproduce it by hand you send both versions and show that the responses differ.

UNION query appends a second SELECT so its results come back in the normal response. This is the strongest everyday result because data visibly crosses into the page. Error-based is similar in effect: it provokes a database error that contains the data you asked for, which requires the application to surface errors.

Time-based blind makes the database sleep when a condition is true, so you read the answer from the response time. It is slow and noisy but it works when nothing is reflected at all. Stacked queries execute a second statement entirely, which is the most dangerous because it can write rather than only read.

### Key points

- Boolean-based: page differs between true and false, no data returned directly
- UNION and error-based: data actually appears in the response
- Time-based: the answer is in the response time, slow but universal
- Stacked: a second statement runs, so writes become possible

## Reproducing and Reporting It

A report that says a tool reported SQL injection is not evidence. What a triager needs is the request, the response, and the reasoning that connects them. For a boolean-based finding that means two requests side by side, one with a true condition and one with a false one, and a visible difference between the responses.

For a time-based finding it means timings: a baseline request, a request with a sleep, and the measured difference, ideally repeated so it is clearly not network jitter. For UNION or error-based it means the data itself appearing in the response, redacted if it is real personal information.

Add the database fingerprint if the tool determined one. Naming the backend correctly shows the finding is understood rather than copied out of a scanner, and it helps the recipient reproduce it on their own systems.

### Key points

- Show two requests and the difference, not the tool's verdict
- For time-based, show repeated timings so jitter is ruled out
- Redact real data while still proving retrieval
- Name the database if it was fingerprinted

## Practical tips

- Reproduce by hand before reporting; a tool name is not a proof of concept
- For boolean-based, pick a condition whose true and false forms differ obviously
- For time-based, repeat the measurement at least three times
- Redact personal data in evidence but keep enough to show it was retrieved
- Mention the technique explicitly, since it determines the severity
- If two tools disagree, test the disputed vector by hand rather than averaging them

## Further reading

- [PortSwigger - Blind SQL Injection](https://portswigger.net/web-security/sql-injection/blind): How to extract data when nothing comes back directly
- [OWASP WSTG - Testing for SQL Injection](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection): The manual methodology behind what the tools automate
