---
title: Find an access control bug with two accounts
type: tutorial
summary: Record two logins and replay the requests of one as the other.
---

## What you will have at the end

You will record two distinct test identities on `https://app.northwind.example` (for example `User A` and `User B`, or `Admin` and `Member`), map which endpoints carry object identifiers, replay `User A`'s authenticated requests using `User B`'s session, and verify whether any endpoint leaks data or permits unauthorized changes.

## Before you start

- Have an active **URL** target (`https://app.northwind.example`) with the Chrome extension paired.
- Own **two separate test accounts** on the target app so you never test against another customer's account.
- Complete a short manual crawl as `User A` so key object-referencing endpoints (such as `/api/projects/{id}`, `/api/invoices/{id}`, or `/api/admin/users`) exist in **HTTP request flows**.

## Step by step

1. Open **Authentication** on your URL target and record a login flow for **Account A** (for example `Northwind Admin` or `Northwind User A`) with **Record Auth Flow** in the extension. Open the flow in **Record auth flows**, click **Replay**, then **Save as session**.
2. Sign out in Chrome (or open a clean profile), then record a second login flow labeled **Account B** (for example `Northwind Standard User` or `Northwind User B`). Replay it and save its session too. Each flow keeps its own session.
3. Open **Authorization** in the left rail.
   - Review **Client identity patterns** to identify every token, UUID, numeric ID, or tenant header that binds requests to an account or object.
   - Map your roles and object ownership rules in **Role-based access controls**, **Discretionary access controls**, and **Policy-based access controls** so you have a clear matrix of what Account B must **not** be allowed to read or modify.
4. Open **Starting point**, click **Open requests** on the **Replay requests** card, and select a captured request that belonged to Account A (for example `GET /api/invoices/1042` or `PATCH /api/projects/77`).
5. Send it twice with **Replay**.
   - First, send the original request as Account A and note the `200 OK` response status, body size, and returned fields.
   - Swap the session cookie or `Authorization: Bearer` header to Account B's live token (keeping Account A's resource ID `1042` unchanged).
   - Send the modified request and compare its response with the one Account A got. The change is saved as its own version with its last response, so you can switch between the two.
6. Test three variations on each high-value object endpoint:
   - **Horizontal IDOR:** Same role, different account's resource ID.
   - **Vertical privilege escalation:** Lower role calling an admin endpoint or adding privileged fields (such as `"role": "admin"`) in a `PATCH`/`PUT` body.
   - **Unauthenticated fallback:** Strip cookies and `Authorization` headers completely to check if auth middleware was missed.
7. If an endpoint returns `403 Forbidden`, test whether path or header normalization bypasses the gate in **403 and access bypass** (**nomore403**, **Forbidden**).

## Check your result

- Every tested request and modified replay is saved in version history inside **Replay requests** with its last response, so you have exact raw HTTP request and response proof.
- Any endpoint that returns Account A's private data or accepts a state change under Account B's token is a confirmed access control bug ready for notes and responsible disclosure.

## What to try next

- [Test with more than one account](../guides/test-with-more-than-one-account.md)
- [Replay and change a request](../guides/replay-and-change-a-request.md)
- [Take notes](../guides/take-notes.md)
