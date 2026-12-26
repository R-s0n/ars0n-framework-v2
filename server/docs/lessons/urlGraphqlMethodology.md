---
title: GraphQL - One Endpoint, A Very Different Attack Surface
type: lesson
summary: A GraphQL API puts the whole schema behind a single endpoint and lets the caller compose the query.
---

A GraphQL API puts the whole schema behind a single endpoint and lets the caller compose the query. That collapses the usual per-endpoint testing model and creates a set of problems REST APIs do not have, starting with the fact that the API will often describe itself to you on request.

## Why the Usual Model Does Not Apply

In a REST API each route is a separate thing to find and a separate thing to protect, and your job as a tester starts with enumerating routes. In GraphQL there is usually one route, and what varies is the query sent to it. Enumerating paths tells you almost nothing; enumerating the schema tells you everything.

That changes where the bugs are. Authorization is the biggest one: the resolver for each field has to make its own access decision, and it is very easy for a developer to protect a top-level query while leaving a nested field that reaches the same data unguarded. A query that walks from an object you may see to a related object you may not is the archetypal GraphQL access-control bug.

Availability is the second. Because the caller composes the query, the caller decides how expensive it is. Deeply nested queries, recursive relationships, and large batched requests let a single request cost the server far more than the client, which is why query depth and complexity limits exist and why their absence is a finding.

### Key points

- One endpoint, so route enumeration is replaced by schema enumeration
- Every field needs its own authorization check and often does not have one
- Nested fields frequently bypass protection applied at the top level
- The caller controls query cost, which makes denial of service cheap

## Introspection Is the Front Door

GraphQL includes a standard mechanism for asking the server to describe its own schema. When introspection is enabled you can retrieve every type, field, argument, mutation, and deprecation note in one request, which hands you the complete map of the API including the parts no client uses.

That is not automatically a vulnerability, and plenty of public APIs enable it deliberately. It matters because of what it accelerates: internal mutations, administrative fields, and deprecated operations that were never removed all become visible immediately, and each of those is a testing lead.

When introspection is disabled, the schema is not secret so much as inconvenient. Field names can be recovered by guessing against the server's own suggestion messages, which is what one of the tools in this section automates. Treat a disabled introspection endpoint as a speed bump rather than a control.

### Key points

- Introspection returns the full schema in a single request
- It exposes internal, administrative, and deprecated operations
- Enabled introspection is a lead multiplier, not automatically a finding
- Disabled introspection can still be recovered field by field

## Practical tips

- Try introspection first; if it works, read the mutation list before anything else
- Look for nested paths that reach data the top-level query protects
- Test every mutation you find, since mutations change state and are often less reviewed
- Check for depth and complexity limits by nesting a query deliberately
- Watch error messages, which frequently suggest valid field names
- Aliases let you repeat an operation many times in one request, which matters for rate limits

## Further reading

- [PortSwigger - GraphQL API Vulnerabilities](https://portswigger.net/web-security/graphql): Introspection, suggestions, and access control with labs
- [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html): The defences, and therefore the checklist
