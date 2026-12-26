---
title: Reading the Attack Surface - Grouping and Understanding Endpoints
type: lesson
summary: A raw list of hundreds of endpoints is overwhelming.
---

A raw list of hundreds of endpoints is overwhelming. This lesson covers how to group them by function, read the properties that matter (methods, parameters, IDs), and spot the endpoints that invite specific attacks.

## Group by Function to Make Sense of It

A flat list of 300 URLs is hard to reason about; the same 300 grouped by function is a map. Sort endpoints into buckets: authentication and session (login, logout, password reset, OAuth), account and profile, the app's core business features, file handling (upload, download, export, import), search and filtering, and infrastructure routes (API, admin, internal, debug, health).

Grouping immediately reveals where the risk concentrates. Authentication endpoints attract auth-bypass and account-takeover testing; file handlers attract upload and traversal testing; admin and internal routes attract access-control testing. The category tells you which playbook to open.

Grouping also surfaces gaps and oddities: an admin route with no obvious login, a v1 API alongside a v3, a debug endpoint in production. Anomalies are often where bugs hide, and they only stand out once the surface is organized.

### Key points

- Grouping turns a flat list into a navigable map of the app
- Each functional category invites specific vulnerability tests
- Auth, file handling, and admin/internal routes concentrate risk
- Anomalies (orphan admin routes, old API versions) are prime leads

## Read the Properties That Predict Bugs

Beyond the path, each endpoint has properties that tell you how to test it. HTTP method matters a lot: GET usually reads, while POST/PUT/PATCH/DELETE change state - state-changing endpoints carry more risk (CSRF, unauthorized actions) and deserve more attention. Whether an endpoint takes parameters determines whether injection and IDOR testing even apply.

Watch for specific input shapes. An endpoint that references an object ID (/order/1234, ?user_id=...) is an IDOR candidate. One that takes a URL or hostname (?url=, ?redirect=, ?next=) invites SSRF and open-redirect testing. One that takes a filename or path (?file=, ?path=) invites path traversal. One whose response echoes your input invites XSS.

Finally, note the response behavior: what status codes an endpoint returns, whether it returns more data than the UI shows (data exposure), and whether its behavior changes with authentication. These properties, read across the whole inventory, let you plan targeted testing instead of poking blindly.

### Key points

- Write methods (POST/PUT/DELETE) are higher-risk than reads
- Object-ID parameters signal IDOR; URL/file parameters signal SSRF/traversal
- Input-reflecting endpoints signal XSS
- Response size/status/auth-sensitivity guide where to dig

## Practical tips

- Group endpoints by function before you start testing - it reveals the risk map
- Flag every endpoint with an object ID as an IDOR candidate
- Flag url=/redirect=/next= params for SSRF and open-redirect testing
- Flag file=/path= params for path traversal
- Note state-changing (POST/PUT/DELETE) endpoints - they carry more risk than reads

## Further reading

- [OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0x11-t10/): The most common API endpoint vulnerabilities
- [PortSwigger - All topics](https://portswigger.net/web-security/all-topics): Labs covering the bug classes each endpoint type invites
