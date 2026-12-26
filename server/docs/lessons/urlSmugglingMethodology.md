---
title: Request Smuggling and Desync
type: lesson
summary: When a front-end proxy and a back-end server disagree about where one request ends and the next begins, you can hide a second request inside the first.
---

When a front-end proxy and a back-end server disagree about where one request ends and the next begins, you can hide a second request inside the first. The back end then attaches your hidden request to whoever's connection comes next, which is what makes this class so severe.

## A Disagreement About Length

HTTP has two ways to say how long a body is: a Content-Length header, and chunked transfer encoding. When a request contains both, the specification says what should happen, but a front end and a back end can still resolve it differently. One reads to the length, the other reads to the terminating chunk, and the bytes between the two interpretations become the start of what the back end considers the next request.

That leftover is the smuggled request. It sits at the front of the connection waiting for the next real request to be appended to it, so the next user's request gets combined with your prefix. Depending on the shape, this lets you redirect other users' requests, poison a shared cache, capture other people's request data, or reach endpoints the front end would have refused.

HTTP/2 introduces its own version. When a front end speaks HTTP/2 and downgrades to HTTP/1.1 for the back end, the length information has to be rewritten, and errors in that rewriting produce the same desynchronisation.

### Key points

- The bug is a disagreement about where a request ends
- The leftover bytes become a prefix on the next user's request
- Impact includes hijacking other users' requests and bypassing front-end controls
- HTTP/2 downgrade introduces a second family of the same problem

## The Class Most Likely to Cause Damage

Everything about this class affects other people by design. The mechanism is attaching your content to somebody else's connection, so a successful test is a successful interference with real users. On a busy production system, a smuggled prefix can be picked up by an ordinary visitor within seconds.

It can also break things outright. A desynchronised connection can cause errors for unrelated users, and repeated testing can leave a pool of connections in a bad state. This is the section where the safest useful thing is often to establish that the desync exists and stop there.

Many bug bounty programs place restrictions on this class for exactly these reasons. Check the program rules before testing, keep the volume low, and prefer timing-based detection over exploitation that involves capturing another person's request.

### Key points

- A successful test interferes with real users by design
- Desynchronised connections can break unrelated traffic
- Establish that the desync exists rather than exploiting it fully
- Check the program rules first; this class is often restricted

## Practical tips

- Read the program rules before testing this class at all
- Prefer timing-based detection to exploitation involving other users' requests
- Test outside peak hours where you have any choice about it
- Keep the number of attempts low; this is not a class to brute force
- Stop as soon as the desync is established rather than chaining further
- Report promptly, since a discovered desync is actively dangerous to the target

## Further reading

- [PortSwigger - HTTP Request Smuggling](https://portswigger.net/web-security/request-smuggling): The definitive material, including safe detection methodology
- [PortSwigger - Advanced Request Smuggling](https://portswigger.net/web-security/request-smuggling/advanced): HTTP/2 downgrade and the newer variants
