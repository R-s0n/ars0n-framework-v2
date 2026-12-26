---
title: Dalfox, DOMDig, and xssFuzz - Three Different Questions
type: lesson
summary: These three tools do not overlap as much as their descriptions suggest.
---

These three tools do not overlap as much as their descriptions suggest. One analyses reflection and context, one drives a real browser to catch DOM sinks, and one does a straightforward substring check. Knowing which question each answers tells you what a result from it is worth.

## What Each Tool Actually Does

Dalfox is the workhorse. It sends payloads, finds where they land, works out the surrounding context, and reports a verified finding when the payload escapes that context. It also performs static analysis of the response and can report a finding type that means the parameter looks dangerous without any payload having been proven to fire.

DOMDig drives a real Chromium browser. It loads the page, interacts with it, and watches whether attacker-controlled data reaches a dangerous DOM sink. This is the only one of the three that can find DOM-based XSS, and it is correspondingly slower.

xssFuzz is the simplest: it sends payloads and checks whether the payload string appears in the response. That is a plain substring test with no understanding of context whatsoever. It is fast and it casts a wide net, and every one of its hits needs manual confirmation because a payload echoed inside an encoded attribute matches just as happily as one that executes.

### Key points

- Dalfox: payload plus context analysis, the best single default
- DOMDig: real browser, the only one that finds DOM-based XSS
- xssFuzz: substring match, wide net, every hit needs checking
- Their findings are not interchangeable and should not be compared directly

## Reading Dalfox Finding Types

Dalfox labels its findings by type and the labels matter more than the severity. A verified finding means a payload was sent and the tool determined it escaped its surrounding context. That is the strongest thing the tool says and it is still worth confirming in a browser, because current Dalfox versions do not ship a headless browser of their own for the general case.

An analysis finding is static: the tool looked at the response and concluded the parameter is reflected somewhere risky. No payload was proven to fire, and there may be no interesting exchange to show. Treat these as leads to test by hand rather than as findings.

There is one exception worth knowing. When a finding's detection method is out-of-band, something in the target genuinely called back to the collector. That is not a reflection heuristic, that is real execution, and it is the strongest signal any of these tools produce.

### Key points

- Verified means the payload escaped its context, which is strong but still worth confirming
- Analysis findings are static reasoning with no payload fired
- An out-of-band detection is real execution and outranks everything else
- Read the type, not the severity, when triaging

## Practical tips

- Run all three; they miss different things and agreement between them raises confidence
- Give DOMDig time, since driving a browser is much slower than sending requests
- Treat every xssFuzz hit as unconfirmed until you have looked at the surrounding context
- Blind XSS needs a collector, so configure the callback before running rather than after
- If a run finishes far faster than the others, suspect it aborted rather than that it found nothing
- Check the run status and not only the finding count, since an aborted run reports zero findings

## Further reading

- [Dalfox](https://github.com/hahwul/dalfox): Parameter analysis and XSS scanner
- [DOMDig](https://github.com/fcavallarin/domdig): DOM XSS scanner built on a real browser
