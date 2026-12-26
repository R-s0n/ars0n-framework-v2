---
title: Where Vectors Come From and What Gets Lost
type: lesson
summary: Four sources feed this list - the manual crawl, the discovered endpoints, the hidden-parameter tools, and the fuzzer.
---

Four sources feed this list: the manual crawl, the discovered endpoints, the hidden-parameter tools, and the fuzzer. Each contributes something the others cannot, and each loses something in the process. Knowing which is which tells you where your blind spots are.

## The Four Sources

The manual crawl is the highest-quality source. It contributes real requests, with real headers and real bodies, captured from an authenticated browser doing things a crawler cannot do. It is also the only source that produces full request bytes, which is what later reproduction steps are built from.

Discovered endpoints come from crawling and archive mining and contribute breadth: pages nobody linked to any more, old API versions, and routes the application no longer advertises. They usually arrive as a URL and nothing else, so their parameter sets are thin.

Hidden-parameter tools contribute parameters that exist but are never shown, which is often the most valuable single addition to the list. The fuzzer contributes paths and names that nothing links to at all. Together they cover the two kinds of hidden thing: an input nobody mentions and a resource nobody links.

### Key points

- The manual crawl gives depth, authentication, and full request bytes
- Endpoint discovery gives breadth and history
- Parameter enumeration finds inputs the application never advertises
- Fuzzing finds resources nothing links to

## What Consolidation Cannot Recover

Consolidation deduplicates and merges, but it cannot invent what was never captured. A form you did not submit during the manual crawl produces no body vector, and no amount of consolidating will conjure one. On the reference target a newsletter subscribe form was never submitted during the crawl, so it never became a vector, so every scanner reported clean on it, and it turned out to hold a real cross-site scripting vulnerability.

The lesson is that the vector list inherits the gaps of everything upstream. Reading it critically is the cheapest quality check in the workflow: pull up the application, list its features from memory, and confirm each one appears. Anything missing is a hole you can still fix by crawling that feature or adding the vector by hand.

This is also the moment to notice imbalance. A hundred query vectors and two body vectors on an application full of forms means the crawl mostly clicked links rather than submitting them.

### Key points

- A feature you never exercised produces no vector and always reports clean
- The vector list inherits every gap from every upstream step
- Compare the list against the features you know exist, from memory
- Imbalance between insertion points usually reveals how the crawl was done

## Practical tips

- Go back and submit every form you skipped, then re-consolidate before scanning
- Sanity-check the list against the application's own navigation, feature by feature
- Authenticated crawl data is the most valuable input here, so capture it first
- Re-consolidate after each discovery tool rather than once at the end
- Add high-value vectors manually when you know the input exists but nothing captured it
- Treat a suspiciously small vector count as evidence about your crawl, not about the target

## Further reading

- [OWASP WSTG - Map Execution Paths Through Application](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/07-Map_Execution_Paths_Through_Application): Making sure your map covers the application rather than the parts you happened to visit
