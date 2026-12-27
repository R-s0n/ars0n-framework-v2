---
title: Request Flows - Why a Single Request Is the Wrong Unit
type: lesson
summary: One click in a browser is almost never one request.
---

One click in a browser is almost never one request. This section groups the requests that belong together, so you can see a mechanism before you try to test any part of it, and so the steps that only work in sequence can be replayed in sequence.

## One Click, Half a Dozen Requests

Submit a login form and the browser does not send one request. It sends the POST, receives a 302, follows it with a GET of the page it lands on, and then runs whatever that page's JavaScript asks for: a session check, a profile fetch, a feature-flag call, three analytics beacons. Six or seven requests, one user action, and only two of them are interesting.

Bigger mechanisms are worse. An OAuth handshake is typically four redirects across three hosts, tied together by a state parameter minted on the first and validated on the last. A password reset is a POST, an email, a GET carrying a token in the query string, and a second POST that consumes it. A checkout is a quote, a payment intent, a confirmation, and a webhook you never see at all.

Test any one of those requests on its own and you are usually testing nothing. Replaying the OAuth callback without the request that minted the state gets you an error page. Replaying the second half of a reset without the first gets you an expired token. The sequence is the thing under test, so the sequence has to be the unit you work with.

### Key points

- A form submit is a POST, a redirect, a page load, and the requests that page fires
- An OAuth handshake is several redirects across several hosts, tied together by one parameter
- Requests that only make sense in order cannot be judged one at a time
- The interesting request is usually the second or third in the group, not the first

## You Cannot Choose What You Cannot See Grouped

The capture corpus from a manual crawl is a flat list, in time order, of everything the browser did. On a real target that is thousands of rows, roughly ninety per cent of them scripts, stylesheets, fonts, images, and analytics pings. Scrolling that to work out which POST went with which redirect is not analysis, it is archaeology.

Flow reconstruction reads the same rows a second time and draws them as a graph: the navigation that started it, the redirects it followed, and the requests the page issued afterwards, with an edge for each relationship and the reason that edge was drawn. Nothing is sent to the target to build this. It is a second reading of what the crawl already stored.

The noise is hidden rather than deleted. The graph shows the request types that carry application behaviour and puts the rest behind a count and a toggle, because a diagram that omits things silently is worse than no diagram. When the header says 398 of 2,723 shown, you know exactly how much you are not looking at, and one click shows the rest.

### Key points

- The raw capture list is time-ordered and mostly subresources
- A flow is drawn from stored captures; building one sends nothing
- Every edge carries the reason it was drawn, so you can weigh it yourself
- Hidden requests are counted and one toggle away, never dropped

## Practical tips

- Crawl the feature end to end first; a flow can only ever contain what was captured
- Start with the flows that contain a redirect chain, since that is where state gets carried and dropped
- Read the edge reasons before trusting a grouping, especially on script-initiated requests
- Turn the hidden requests on once per flow to check nothing interesting was filtered away
- A flow with a single node is usually a page you loaded directly rather than a mechanism
- Note which request in the flow carries the decision; that is the one you will be editing later

## Further reading

- [MDN - HTTP redirections](https://developer.mozilla.org/en-US/docs/Web/HTTP/Redirections): What the browser does with a 302, and why the chain matters
- [PortSwigger - OAuth 2.0 authentication vulnerabilities](https://portswigger.net/web-security/oauth): A worked example of a mechanism that is only testable as a sequence
