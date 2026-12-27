---
title: Turning a GraphQL Misconfiguration Into a Finding
type: lesson
summary: Most GraphQL scan output is configuration observations.
---

Most GraphQL scan output is configuration observations. This lesson is about which of those actually matter and how to develop one into something with demonstrated impact.

## From Observation to Impact

Introspection enabled is an observation. Introspection enabled plus a mutation that lets a standard user change another user's role is a finding, and the second half is the part that requires you rather than the tool. The path from one to the other is reading the schema and testing the operations it reveals.

Start with mutations, since they change state and are consistently less reviewed than queries. Then look for fields that reach across ownership boundaries: a query for your own object that exposes a nested user, organisation, or payment object is the classic shape. Then check whether the same nested route works with an identifier belonging to someone else.

For availability findings, demonstrate cost rather than damage. Showing that a modestly nested query takes many seconds establishes that no complexity limit exists, without needing to take anything down.

### Key points

- A configuration observation is the start of the work, not the end
- Mutations first; they change state and get less review
- Look for nested fields that cross an ownership boundary
- For cost issues, demonstrate expense rather than causing an outage

## Evidence That Travels

A GraphQL report should contain the exact query, the exact response, and the identity the query was sent as. Because everything happens at one endpoint, the query text is the whole proof of concept, and a report that describes it in prose rather than quoting it is hard to act on.

Where the finding is an access-control problem, include both sides: the query as the authorised user and the same query as the unauthorised one, so the difference is visible. Redact the actual personal data while leaving the structure intact.

Say which engine it is if graphw00f identified it. Implementation matters for the fix, and it demonstrates that the finding was investigated rather than copied from a scanner summary.

### Key points

- Quote the exact query and response; the query is the proof of concept
- For access control, show the same query under two identities
- Redact personal data while keeping the structure visible
- Name the engine, since it affects the remediation

## Practical tips

- Retrieve the schema first, then read the mutations before anything else
- Test nested field access with another account's identifier
- Use aliases to check whether rate limiting counts requests or operations
- Demonstrate query cost with timings rather than by causing an outage
- Quote queries verbatim in the report
- Check whether GET is accepted for mutations, since that enables cross-site request forgery

## Further reading

- [PortSwigger - Working with GraphQL](https://portswigger.net/web-security/graphql/what-is-graphql): The mechanics you need in order to write the proof of concept
