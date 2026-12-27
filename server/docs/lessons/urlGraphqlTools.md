---
title: graphql-cop, Clairvoyance, and graphw00f
type: lesson
summary: graphw00f identifies the engine, graphql-cop audits the endpoint for common misconfigurations, and Clairvoyance rebuilds a schema when introspection is switched off.
---

graphw00f identifies the engine, graphql-cop audits the endpoint for common misconfigurations, and Clairvoyance rebuilds a schema when introspection is switched off. They run against endpoints rather than parameters, so the endpoint list is what determines coverage.

## Fingerprint, Audit, Recover

graphw00f fingerprints the server implementation. That matters more than it sounds, because implementations differ substantially in which protections they apply by default, how they handle batching, what their error messages reveal, and which known issues apply. Knowing the engine turns a generic checklist into a specific one.

graphql-cop runs a set of audit checks against the endpoint: whether introspection is available, whether the server accepts GET for mutations, whether batching is allowed, whether field suggestions leak names, and similar. It is fast and it is the best first pass on a newly discovered endpoint.

Clairvoyance is the recovery tool. When introspection is disabled it uses the server's own suggestion messages to work out valid field names and rebuilds an approximate schema. It is slower and noisier than introspection but it turns a closed door into an inconvenience.

### Key points

- graphw00f: engine identification, which narrows every later check
- graphql-cop: fast misconfiguration audit, the natural first pass
- Clairvoyance: schema recovery when introspection is disabled
- All three work per endpoint, so the endpoint list determines coverage

## Reading the Results Carefully

Audit tools in this space have a tendency to report a known issue against an engine on the basis of a fingerprint rather than on the basis of a test. A claim that a specific published vulnerability is present should be treated as a hypothesis about the version, and confirmed independently before it goes anywhere near a report.

Denial of service checks are usually excluded by default and should stay excluded unless the program explicitly permits them, because the test is the attack. Note that these exclusions are matched by name, so a checklist entry that is spelled differently will not be caught by the exclusion.

Finally, remember that a misconfiguration is not always a vulnerability. Introspection enabled on a public API that documents its schema anyway is a note, not a finding. What matters is what it exposes that was not meant to be exposed.

### Key points

- A version-based vulnerability claim needs independent confirmation
- Denial of service checks are the attack; leave them off unless permitted
- Exclusions match by name, so a differently spelled check slips through
- Introspection on a documented public API is a note, not a finding

## Practical tips

- Find the endpoint first; it is often at a conventional path but not always
- Run graphw00f before the others so the audit is interpreted in context
- Confirm any version-based claim yourself before reporting it
- Keep denial of service checks disabled unless the program allows them
- If introspection is off, try Clairvoyance rather than assuming the schema is hidden
- Test mutations by hand once the schema is known; that is where the impact is

## Further reading

- [graphw00f](https://github.com/dolevf/graphw00f): GraphQL engine fingerprinting
- [Clairvoyance](https://github.com/nikitastupin/clairvoyance): Schema recovery without introspection
