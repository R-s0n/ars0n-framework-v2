---
title: What to Map and Document While Crawling
type: lesson
summary: A manual crawl is only valuable if you capture what you learn.
---

A manual crawl is only valuable if you capture what you learn. This lesson covers the specific things to look for - features, roles, objects, and mechanisms - and how documenting them turns an aimless click-through into a targeted testing plan.

## Map Features, Roles, and Trust Boundaries

Start by listing what the application lets people do, and who is allowed to do each thing. Anonymous visitors, registered users, and administrators usually have different powers. Every place the app decides 'you're allowed to see or do this and you're not' is a trust boundary - and trust boundaries are where access-control bugs live.

If you can obtain more than one account, this becomes very powerful: log in as User A in one browser and User B in another, then compare. Anything User A can reach that should be private to User B is a candidate for a broken-access-control or IDOR finding.

Note administrative or privileged features even if you can't access them yet. Knowing an /admin panel or a 'delete any user' API exists tells you what a successful privilege-escalation attack would target.

### Key points

- List capabilities per role: anonymous vs. user vs. admin
- Every 'allowed / not allowed' decision is a trust boundary worth testing
- Two accounts let you test cross-user access directly (A trying to reach B's data)
- Record privileged features as goals even before you can reach them

## Catalog Objects and Identifiers (IDOR Fuel)

Applications constantly reference objects by identifiers: user IDs, order numbers, invoice IDs, document UUIDs, account numbers. Anywhere you see one of these - in a URL, a query string, a JSON body, or a header - write it down along with what it refers to.

These identifiers are the raw material for Insecure Direct Object Reference (IDOR) testing: the classic bug where changing /invoice/1001 to /invoice/1002 shows you someone else's invoice because the server checks that you're logged in but not that the object belongs to you.

Note the format of each identifier too. Sequential integers are trivially guessable; UUIDs are not - but UUIDs still matter if they leak somewhere else in the app. The pattern of identifiers guides how you'll test them later.

### Key points

- Record every ID/number the app exposes and what it refers to
- Changing another user's ID is the core IDOR test
- Sequential IDs are guessable; UUIDs usually must be leaked to be abused
- Object identifiers become concrete test cases in later phases

### Examples

Sequential IDs are the simplest IDOR test

```text
GET /api/v1/invoice/1001  ->  try 1002, 1000, 999
```

Parameters that name an object are prime IDOR targets

```text
GET /account?user_id=me  ->  try another user's id
```

## Spot the Mechanisms You'll Attack Later

While crawling, watch the proxy for the application's core mechanisms: authentication and password-reset flows, OAuth/SSO redirects, file uploads, search and filtering, anything that reflects your input back into the page, API endpoints (often under /api/), and any request that returns more data than the UI shows.

Each mechanism maps to vulnerability classes you'll test later: reflected input points to XSS; file upload points to malicious upload and path traversal; redirects point to open redirect, SSRF, or OAuth token theft; search parameters point to SQL/NoSQL injection; over-fetching APIs point to excessive data exposure. Recognizing the mechanism tells you which attacks are relevant.

Capture a concrete example of each mechanism (the actual request) in your notes and in your proxy's Replay tool. When you reach the Threat Modeling step of this workflow, these mechanisms and objects are exactly what you'll document and reason about systematically.

### Key points

- Auth flows, uploads, redirects, search, reflected input, and APIs are high-value mechanisms
- Each mechanism points to specific vulnerability classes to test
- Save a real example request for each mechanism you find
- Your notes here feed directly into the Threat Modeling step

## Practical tips

- Keep a simple notes file: Endpoints, Parameters, Object IDs, Roles, and 'Weird' observations
- For every ID you see, ask 'whose is this, and what if I change it?'
- Register two accounts when allowed - cross-user testing is where IDOR falls out
- Flag any request whose response contains more than the page displays (over-fetching equals data exposure)
- Note tech-stack hints (headers, cookies, error pages) - they guide which payloads to try later

## Further reading

- [OWASP - Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/): The #1 web vulnerability class - found by understanding roles and objects
- [PortSwigger - Access control vulnerabilities](https://portswigger.net/web-security/access-control): Free labs on IDOR and access-control testing
- [OWASP WSTG - Testing for IDOR](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References/): Methodology for finding object-reference bugs
