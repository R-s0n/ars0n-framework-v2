---
title: WCVS and CacheBoom
type: lesson
summary: Both automate the search for unkeyed input, sending candidate headers and parameters and watching for a poisoned response.
---

Both automate the search for unkeyed input, sending candidate headers and parameters and watching for a poisoned response. Two properties of how they run matter more than their feature lists: they work on URLs rather than on parameter vectors, and they are prone to losing their own output.

## URL Scanners, Not Vector Scanners

Most tools in this workflow test a specific parameter at a specific insertion point. These two do not; they take a URL and vary the request around it, mostly headers, looking for anything unkeyed that changes the response. That is the right model for this bug class, because the payload usually goes in a header the vector list never captured.

The consequence is that the unit of work here is the URL, so the same page reached through several vectors collapses into one scan. It also means the value comes from choosing which URLs to test rather than from having a large vector list. Cacheable pages are what matter, and the response headers tell you which those are.

It also means a clean result covers the headers the tool chose to try, not every possible unkeyed input. A header specific to this application's own infrastructure will not be in anyone's default list.

### Key points

- These tools vary the request around a URL rather than testing one parameter
- The unit of work is the URL, so pick cacheable pages deliberately
- Coverage is limited to the header list the tool carries
- Application-specific headers need to be added by hand

## Two Ways They Report Nothing

The first is output buffering. These tools produce their results on standard output, and when that output is captured without being flushed properly the findings can be lost after the tool has already found them. The scan succeeds, the tool prints its result, and the result never reaches whatever was reading it. The visible outcome is a clean scan.

The second is a cache that was never hit. If the responses were not cached during the test, no amount of unkeyed input will produce a poisoned hit, and the tool will correctly report nothing. That is a statement about the test conditions, not about the target's cache behaviour.

Both are worth checking before accepting a clean result, and the check is the same in each case: look at the response headers for one of the URLs tested and confirm a cache was actually in play.

### Key points

- Output lost in buffering looks exactly like a clean scan
- If nothing was cached during the test, nothing can be poisoned
- Check cache headers on a tested URL before believing a clean result
- A clean result covers the headers tried, not all possible unkeyed input

## Practical tips

- Pick URLs that are demonstrably cacheable rather than scanning everything
- Check the cache status headers before and after a run
- Add application-specific headers to the candidate list where you can
- Re-run a promising URL by hand to confirm a hit is reproducible
- Use a unique query parameter while testing so you do not poison shared entries
- Treat an empty result on a page with no cache headers as untested rather than clean

## Further reading

- [Web Cache Vulnerability Scanner](https://github.com/Hackmanit/Web-Cache-Vulnerability-Scanner): The scanner behind the WCVS card
- [PortSwigger - Cache Key Flaws](https://portswigger.net/web-security/web-cache-poisoning/exploiting-design-flaws): How cache key handling itself becomes the vulnerability
