---
title: Nuclei DAST, REcollapse, and SSRFmap
type: lesson
summary: These three are a pipeline rather than three alternatives.
---

These three are a pipeline rather than three alternatives. Nuclei is the detector, REcollapse generates the mutations that get past a filter, and SSRFmap is the exploitation stage that only makes sense once something has been found.

## Detector, Mutator, Exploiter

Nuclei running in DAST mode is the detector. It injects template-driven payloads into your vectors and matches the responses, and it is what actually finds the open redirects and the SSRF candidates in this section. Everything else follows from what it reports.

REcollapse is a mutation generator. Its purpose is defeating input filters by systematically varying encodings, unicode normalisation, and byte-level tricks, on the basis that a filter which blocks an obvious payload frequently accepts a normalised variant that the backend later interprets the same way. It is most valuable on a parameter you already believe is interesting but which rejects the direct payload.

SSRFmap is the exploitation stage. Once a request is known to be forgeable, it works through what can be reached from there, including internal services and cloud metadata. Running it before something has been found is wasted time, which is why it is gated behind a finding.

### Key points

- Nuclei DAST is the detector that drives this section
- REcollapse generates filter-bypassing mutations for a parameter that resists direct payloads
- SSRFmap is exploitation and only makes sense after a finding
- Run them in that order rather than all at once

## The Matcher Trap

Nuclei can be configured to emit a result for every request it makes, including the ones that did not match, annotating each with whether the match succeeded. If whatever reads that output ignores the annotation, every non-match becomes a finding. During this project that produced 53 fabricated high-severity findings in a single run, all of them from requests that had explicitly not matched.

The second half of the same trap is a weak matcher. An open-redirect template whose matcher is satisfied by the literal text of a Location header will fire on every response that redirects anywhere at all, including entirely normal redirects to the site's own pages. A matcher has to check that the destination is the attacker-controlled one, not merely that a redirect happened.

Both were fixed here, but the lesson generalises: when a scanner reports a large number of identical high-severity findings across unrelated vectors, the matcher is the first thing to doubt. Real vulnerabilities are not evenly distributed.

### Key points

- A non-match annotated as a non-match is not a finding
- A matcher must confirm the destination, not merely that a redirect occurred
- Many identical high-severity findings across unrelated vectors means a broken matcher
- Real vulnerabilities cluster; fabricated ones are uniform

## Practical tips

- Configure the collector before running, since blind SSRF produces nothing without one
- Treat a run where nearly every vector reports the same finding as a matcher problem
- Use REcollapse on parameters that look interesting but reject direct payloads
- Do not run SSRFmap speculatively; it is for confirmed forgeable requests
- Confirm one redirect finding by hand before triaging the rest of the batch
- Keep the callback identifier unique per vector so attribution is unambiguous

## Further reading

- [Nuclei](https://github.com/projectdiscovery/nuclei): Template-driven scanning, including DAST mode
- [REcollapse](https://github.com/0xacb/recollapse): Generating mutations that survive input filters
