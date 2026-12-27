---
title: Separating a Real Desync From a Slow Server
type: lesson
summary: Because detection is timing-based, most reported smuggling candidates are not vulnerabilities.
---

Because detection is timing-based, most reported smuggling candidates are not vulnerabilities. This lesson is the discipline that tells the difference, and the reason to stop as soon as it does.

## The Differential Test

The evidence for a desync is not that one request was slow. It is that a request crafted to desynchronise behaves differently from an otherwise identical request crafted not to, consistently, across repetitions. That differential is what rules out load and jitter, because both would affect the two variants equally.

Run both variants interleaved rather than in blocks, so a change in the target's condition partway through cannot masquerade as a difference between them. Repeat enough times that the pattern is unmistakable, and record the timings rather than describing them.

If the difference disappears when you interleave, or if both variants slow down together, you were measuring the target's mood rather than its parsing.

### Key points

- The evidence is a consistent difference between two crafted variants
- Interleave the variants so conditions affect both equally
- Repeat enough times that the pattern is unambiguous
- Record actual timings, not impressions

## Stopping at the Right Point

Once the differential holds up, you have enough for a report. The next step in a full exploitation chain involves capturing another user's request or poisoning something shared, and both of those affect real people. In most programs that is beyond what you are authorised to do, and it is rarely necessary to establish severity.

A good smuggling report describes the front-end and back-end disagreement, shows the differential evidence, and explains what the desync would permit, without having done it. Triagers for this class understand the mechanism and do not need you to have hijacked a real session to take it seriously.

Report quickly. An exploitable desync on a production system is dangerous while it exists, and unlike most findings, somebody else stumbling onto it can cause real damage without meaning to.

### Key points

- The differential evidence is enough; full exploitation is not required
- Capturing another user's request is usually outside authorisation
- Describe what the desync permits rather than demonstrating it on real users
- Report quickly; this class is dangerous while it remains open

## Practical tips

- Interleave your two variants rather than running them in blocks
- Record raw timings and include them in the report
- Re-test from a different network to rule out a problem on your side
- Check whether a rate limiter engaged during the run
- Stop at the differential; do not chain into other users' traffic
- Report immediately rather than continuing to explore

## Further reading

- [PortSwigger - Request Smuggling Exploitation](https://portswigger.net/web-security/request-smuggling/exploiting): What a desync permits, which is what you describe rather than perform
