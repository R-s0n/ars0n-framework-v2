---
title: The Five Insertion Points
type: lesson
summary: A payload can go in five places - the query string, the request body, a header, a cookie, or the path itself.
---

A payload can go in five places: the query string, the request body, a header, a cookie, or the path itself. Each is a separate vector because each reaches different code, and the ones nobody tests are the ones nobody sanitised.

## Query, Body, Header, Cookie, Path

Query and body are the obvious two and get the vast majority of attention, both from testers and from the developers who wrote the validation. Header, cookie, and path are the ones that get skipped, which is precisely why they are worth testing: input that arrives somewhere unexpected is input that was probably never filtered.

Headers are a rich surface. X-Forwarded-For and X-Forwarded-Host end up in logs, in generated URLs, and in cache keys. Referer and User-Agent get written to analytics tables, frequently by concatenating them into a query. Custom application headers are often parsed with far less care than a form field.

Cookies are read on essentially every request and are trusted more than they should be, because developers reason that the server set them. The path is the fifth, and it matters for anything that maps a URL segment onto a filesystem path, a template name, or a database lookup.

### Key points

- Query and body are tested constantly and hardened accordingly
- Headers reach logs, generated URLs, and cache keys
- Cookies are trusted because the server set them, which is not a guarantee
- Path segments matter wherever a URL maps onto a file, template, or record

## Coverage Gaps Look Exactly Like Clean Results

If your vector list contains no header vectors and no path vectors, then every scan you run will report nothing wrong with headers or paths. Not because they are safe, but because nothing was ever sent there. On the ginandjuice.shop target used to develop this workflow, the consolidated list contained zero of each, and the resulting reports were technically accurate and completely misleading.

This happens because insertion points are derived from what was captured. A crawl records the headers the browser chose to send, which is a small and unremarkable set, and paths only become vectors when something in the discovery phase suggests the segment is dynamic.

The fix is to add them deliberately. Pick the endpoints that plausibly consume a header, add the vector by hand, and scan it. A short list of hand-picked header vectors on the right endpoints beats a large list of query vectors on pages that only render static content.

### Key points

- Zero vectors for an insertion point means zero coverage, not zero risk
- Crawls rarely produce header or path vectors on their own
- Check the spread of insertion points before you start scanning
- Add the missing ones by hand on endpoints where they make sense

## Practical tips

- Count vectors per insertion point before scanning and treat any zero as a coverage gap
- Add X-Forwarded-For, X-Forwarded-Host, Referer, and User-Agent vectors on endpoints that log or generate URLs
- Cookie vectors are worth adding wherever a cookie clearly holds application data rather than a session
- Path vectors matter most on routes that end in an identifier or a name
- Not every tool supports every insertion point; check before assuming a section covered one
- A tool that cannot reach an insertion point should be recorded as untested there, not as clean

## Further reading

- [PortSwigger - HTTP Host Header Attacks](https://portswigger.net/web-security/host-header): What goes wrong when a header is trusted
- [OWASP WSTG - Testing for HTTP Parameter Pollution](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/04-Testing_for_HTTP_Parameter_Pollution): Where the same parameter arrives in more than one place
