---
title: Authorization
type: step
summary: Identities, roles and access rules.
---

## What this step is for

Model who can do what: identities, roles and access rules.

## What it needs

A URL scope target (for example `https://app.northwind.example`). No prior step is required to open this step.

## Do this

1. Review the requirements and configure any needed options on the cards in **Authorization**.
2. Start the tools (**Authorization**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [Authorization](../../workflows/url/authorization.md): Identity patterns and access rules to test for broken access control.

## What comes next

Review your findings in **Notes**, export reports, or continue with the remaining steps in the rail.

## Questions

### Why do I have to model the access rules before testing rather than just scanning?

Every other bug class has an observable signature. Injection produces an error, a delay, or a callback; cross-site scripting produces script execution. Broken access control produces a completely normal HTTP 200 with somebody else's data in it, and there is nothing about that response that looks wrong to a scanner.

That is why this class sits at the top of the OWASP Top Ten and is almost entirely missing from automated scan output. The tool has no idea that an order number belongs to another customer. You do, but only if you wrote it down first.

For each meaningful action, answer three questions: who is allowed, who is explicitly forbidden, and how does the server work out which of those you are. The third one is where the bugs are, because if the server decides you are an administrator by reading a value the caller supplies, the first two answers do not matter.

[Go deeper](../../lessons/urlAuthorizationMethodology.md)

### What are Client Identity Patterns and why is the Attacker-Controlled IDs count called out?

There are three places a server can get your identity. From the session, which is safe because it looks you up from a token it issued. From a claim inside a token, which is fine if the signature is verified and disastrous if it is not. Or from a parameter in the request itself, which is the dangerous one.

Parameter-supplied identity is not automatically a bug, since applications pass object identifiers around all the time. It becomes one when the server uses that identifier to fetch the object and never checks the object belongs to the caller. Because the identifier is right there in the URL or body, testing it is trivial, which is why that count is a direct measure of your IDOR surface.

Do not assume an unguessable identifier is safe. Random identifiers leak constantly through search results, exports, notification emails, shared links, and API responses that return more fields than the interface displays. Unguessable is not the same as authorized.

[Go deeper](../../lessons/urlAuthorizationIdentity.md)

### What is the difference between policy, role, and discretionary access controls?

Role-based control assigns permissions to named roles: administrators may delete, editors may publish, viewers may read. It fails when the role is decided from something the caller controls, when a route is left out of the permission table, or when the interface hides a button while the endpoint behind it stays open.

Policy-based control evaluates rules against attributes at request time, such as approving a refund under a limit during business hours. It fails at the edges, so you attack the boundary value, the missing attribute, and the case the policy author did not consider. Discretionary control lets an owner share an object, and it fails at revocation, expiry, and escalation of a grant.

The forbidden cells are worth more than all the rest put together, because there is no ambiguity about what a successful request means. If the model says a standard user must not delete another user's account and one does, that is a finding and there is nothing to argue about.

[Go deeper](../../lessons/urlAuthorizationControls.md)
