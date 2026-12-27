---
title: Authentication
type: step
summary: Record how the app signs users in.
---

## What this step is for

Record how the app signs users in and keep its sessions alive.

## What it needs

A URL scope target (for example `https://app.northwind.example`). No prior step is required to open this step.

## Do this

1. Review the requirements and configure any needed options on the cards in **Authentication**.
2. Start the tools (**Authentication**) and watch progress on the cards or in **Activity**.
3. Open **Manage sessions** to check that the captured session is there and still valid.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [Authentication](../../workflows/url/authentication.md): Auth flows, session tokens and how long sessions last.

## What comes next

- [Authorization](./authorization.md): Model who can do what: identities, roles and access rules.

## Questions

### Why does it matter so much that the scans run as a logged-in user?

Almost every interesting feature of an application sits behind a login. An unauthenticated crawl reaches the marketing pages, the login form, and very little else, so an unauthenticated scan of an authenticated application mostly tests the login wall. The account settings, the order history, the uploads, and the API behind all of them stay invisible.

The bug classes worth the most are defined in terms of an authenticated identity. You cannot find a flaw about what user A may do to user B's data if you are not logged in as either of them, which is also why two accounts at the same privilege level are worth more than one.

The failure mode here is quiet rather than loud. When a session dies mid-scan, most tools keep sending payloads, keep receiving the login page, keep seeing no evidence of anything, and record every vector as clean. The scan finishes early, reports nothing, and looks like a target with no bugs.

[Go deeper](../../lessons/urlAuthenticationMethodology.md)

### What is an auth flow, and why store the flow instead of just the session token?

A token is a snapshot that is already ageing. Sessions expire on a timer, on idle, on a login elsewhere, and on a deploy, and once a pasted token goes stale a scanner has no way to get another one.

An auth flow is the recipe instead: the exact requests, in order, that turn credentials into a session. Typically that is fetching the login page to pick up a CSRF token, posting the credentials with it, and following the redirect. Recorded once, it can be replayed whenever a fresh session is needed.

Record with the browser extension when the login involves JavaScript, single sign-on, or several steps, since the extension captures exactly what the browser sent. Write the flow by hand when it is a simple form post or a token API. Either way, replay it once before you rely on it, because a flow that has never been replayed is an assumption.

[Go deeper](../../lessons/urlAuthenticationFlows.md)

### How do I tell a real clean result from a scan that spent an hour talking to a login page?

Watch the Active count rather than the total. A long list of session tokens with zero active is exactly the state that produces pages of confident, worthless clean results.

A valid token can still fail for reasons that have nothing to do with the application. Load-balanced deployments often keep session state on one backend and use a companion routing cookie to send you back to it; send the session cookie without the routing cookie and you land somewhere that has never heard of your session. Sending the whole cookie jar rather than the one cookie you think matters avoids most of this.

The practical habit is to distrust speed. A scan that finished far faster than the work should have taken, or that reported clean on something you have reason to believe is vulnerable, should have its session re-checked before you write anything down.

[Go deeper](../../lessons/urlAuthenticationSessions.md)
