---
title: Passive and Active Flow Detection
type: lesson
summary: There are two ways to end up with a flow.
---

There are two ways to end up with a flow. Passive reconstructs what the browser already did, from captures you already have. Active sends requests to discovered endpoints to find routing nobody ever clicked. They find different things, and a flow found by both is a different fact from a flow found by either.

## Passive: A Second Reading of the Crawl

Passive detection sends nothing at all. It groups the captures already stored for this target into flows: a navigation, the redirects it followed, and the requests the page issued afterwards. Everything it shows you is something a browser genuinely did while you were driving it, in the order it happened.

That is its strength and its ceiling. The flows are real, they are authenticated if your crawl was, and the bodies are the bodies the application actually received. But a feature you never used produces no flow, exactly as a form you never submitted produces no attack vector. Passive coverage measures your crawling, not the application.

So the first thing to do with the flow list is compare it against what you know the application does. A target with a password reset, an invite flow, and a checkout, showing three flows in the list, is not telling you the application is small. It is telling you where to go and crawl next.

### Key points

- Passive detection is a read of stored captures and puts no traffic on the target
- The flows are real requests with real bodies, authenticated if your crawl was
- A feature you never exercised produces no flow
- Judge the flow list against the features you know exist, not against itself

## Active: Asking About Routes Nobody Walked

Active detection sends real requests to the endpoints already discovered on this target, with the verbs you choose, and reads what comes back: what redirects where, what a POST does to a route you only ever saw as a GET, which endpoints answer at all. It finds routing that exists but that nothing in your crawl ever triggered.

A flow can carry both labels. When active detection reaches a flow that passive reconstruction already found, it is marked as found by both, and that agreement is information: the route is real and reachable without a browser session driving it. A flow marked active only is the more interesting kind, because nobody browsed it, which often means nobody hardened it either.

Because it sends traffic, it is fenced. A host marked out of scope is never contacted, on the original endpoint and again on every redirect destination, and no setting on the run overrides that. Exclusions you wrote with a reason are enforced the same way. The verb filter runs against the verb each endpoint was observed with, so a GET-only run never invents a GET for something only ever seen as a POST. And the dry run is there to tell you what would go out, in what order, how many requests, and what is being skipped and why, before anything is sent.

### Key points

- Active detection is the only part of this card that puts traffic on the target
- Passive only, active only, and both are three different statements about a flow
- Out of scope is enforced on the endpoint and on every redirect destination
- The verb selection is yours; the scope boundary is not

## Practical tips

- Crawl first, then read the passive flows; active detection is worth more once the corpus is real
- Read the endpoint number on the card before running: it is what a run would send to, not what is ticked
- Start with GET only and a low rate, then widen once you have seen what comes back
- Treat active-only flows as your priority list, since nobody browsed them
- Ask for the dry run and read the skip reasons; that is where the surprises are
- Re-open the flow list after each crawl, since it is rebuilt from captures every time you look

## Further reading

- [OWASP WSTG - Test HTTP Methods](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods): Why sending a verb an endpoint was never observed with is worth doing
- [OWASP WSTG - Information Gathering](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/): Mapping the surface before attacking any part of it
