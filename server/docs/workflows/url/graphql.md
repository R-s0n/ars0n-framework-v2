---
title: GraphQL
type: step
summary: Find and test GraphQL endpoints.
---

## What this step is for

Find GraphQL endpoints and test what their schema exposes.

## What it needs

A URL scope target (for example `https://app.northwind.example`). No prior step is required to open this step.

## Do this

1. Review the requirements and configure any needed options on the cards in **GraphQL**.
2. Start the tools (**graphql-cop**, **clairvoyance**, **graphw00f**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [graphql-cop](../../tools/graphql-cop.md): GraphQL misconfigurations such as introspection and batching.
- [clairvoyance](../../tools/clairvoyance.md): GraphQL schema, even when introspection is off.
- [graphw00f](../../tools/graphw00f.md): Which GraphQL engine runs behind an endpoint.

## What comes next

Review your findings in **Notes**, export reports, or continue with the remaining steps in the rail.

## Questions

### Why does GraphQL need its own section when it is just one endpoint?

That is exactly why. In a REST API each route is a separate thing to find and protect, so testing starts with enumerating routes. In GraphQL there is usually one route and what varies is the query, so enumerating paths tells you almost nothing while enumerating the schema tells you everything.

Authorization is the biggest consequence. Each field's resolver has to make its own access decision, and it is very easy to protect a top-level query while leaving a nested field that reaches the same data unguarded. A query walking from an object you may see to a related object you may not is the archetypal GraphQL bug.

Introspection is the front door: when it is enabled the server describes its entire schema on request, exposing internal mutations, administrative fields, and deprecated operations nobody removed. When it is disabled the schema is not secret so much as inconvenient, since field names can be recovered from the server's own suggestion messages.

[Go deeper](../../lessons/urlGraphqlMethodology.md)

### What do graphw00f, graphql-cop, and Clairvoyance each contribute?

graphw00f fingerprints the server implementation, which matters more than it sounds because implementations differ in which protections they apply by default, how they handle batching, and what their errors reveal. Run it first so everything after is interpreted in context.

graphql-cop audits the endpoint for common misconfigurations: introspection availability, whether GET is accepted for mutations, whether batching is allowed, whether field suggestions leak names. It is fast and makes the natural first pass. Clairvoyance is the recovery tool that rebuilds an approximate schema when introspection is off.

Read the results carefully. Audit tools in this space tend to claim a known vulnerability based on a fingerprint rather than a test, so confirm any version-based claim yourself. Denial of service checks are the attack, so leave them disabled unless the program permits them, and note that exclusions match by name so a differently spelled check slips through.

[Go deeper](../../lessons/urlGraphqlTools.md)

### How do I turn a misconfiguration into a finding with real impact?

Introspection enabled is an observation. Introspection enabled plus a mutation that lets a standard user change another user's role is a finding, and the second half is the part that requires you rather than the tool.

Start with mutations, since they change state and get less review than queries. Then look for fields that cross an ownership boundary, and test the same nested route with an identifier belonging to someone else. For availability issues demonstrate cost rather than damage: showing a modestly nested query takes many seconds establishes that no complexity limit exists without taking anything down.

Because everything happens at one endpoint, the query text is the whole proof of concept. Quote it verbatim along with the response and the identity it was sent as, and for access-control findings show the same query under two identities so the difference is visible.

[Go deeper](../../lessons/urlGraphqlValidation.md)
