---
title: smugglex and http2smugl
type: lesson
summary: smugglex probes the classic HTTP/1.1 length disagreements; http2smugl targets the HTTP/2 downgrade family.
---

smugglex probes the classic HTTP/1.1 length disagreements; http2smugl targets the HTTP/2 downgrade family. Both detect primarily by timing, which is the source of both their usefulness and their false positives.

## Two Families, Two Tools

smugglex works the traditional ground: requests carrying both a Content-Length and a chunked encoding, in the various orderings and obfuscations that make a front end and a back end resolve them differently. It sends probe requests and measures how the connection behaves.

http2smugl targets what happens at the HTTP/2 to HTTP/1.1 boundary. Because the front end must translate length information when it downgrades, there is a separate set of ways to make the two ends disagree, and they do not overlap much with the HTTP/1.1 cases.

They deduplicate their work by endpoint rather than by parameter, because this bug lives in the connection handling rather than in any parameter. That means a small number of well-chosen endpoints is the right input, not the full vector list.

### Key points

- smugglex: classic HTTP/1.1 length disagreements
- http2smugl: the HTTP/2 downgrade family
- The two families barely overlap, so run both
- The unit of work is the endpoint, not the parameter

## Why Timing Detection Produces False Positives

The core detection technique is a request crafted so that a vulnerable server will wait for bytes that never arrive, producing a timeout, while a correctly behaving server responds normally. That makes a timeout the signal, and a timeout has many innocent causes.

There are at least four ways to get a timeout that is not a desync: the target is simply slow under load, a rate limiter has started delaying you, a WAF is holding the connection, or the network between you and the target hiccupped. All four look identical to the tool.

The consequence is that a single timing-based hit is a lead, not a finding. Repeating the probe, taking a baseline against a request that should not desync, and confirming the behaviour is consistent are what separate a real desync from a slow afternoon.

### Key points

- The detection signal is a timeout, which has innocent causes
- Load, rate limiting, WAF behaviour, and network jitter all produce timeouts
- A single timing hit is a lead, not a finding
- Repeat with a baseline before believing it

## Practical tips

- Run both tools; the HTTP/1.1 and HTTP/2 families are largely disjoint
- Feed a small set of chosen endpoints rather than the full vector list
- Repeat every timing-based hit several times before treating it as real
- Take a baseline with an equivalent request that should not desync
- Watch for rate limiting starting mid-run, which will produce a cluster of false hits
- Keep total request volume low, since this class is disruptive

## Further reading

- [http2smugl](https://github.com/neex/http2smugl): HTTP/2 downgrade smuggling detection
- [PortSwigger - Finding Request Smuggling](https://portswigger.net/web-security/request-smuggling/finding): The timing methodology and how to avoid fooling yourself with it
