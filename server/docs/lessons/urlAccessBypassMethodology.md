---
title: 403 Bypass - When the Check and the Route Disagree
type: lesson
summary: A 403 means something refused you.
---

A 403 means something refused you. This section tries to find a way to ask for the same thing that the refusing component does not recognise as the same request, which is almost always a split between where the check is applied and where the routing decision is made.

## Why the Bypass Exists at All

In a typical deployment the access rule and the routing live in different places. A proxy, a WAF, or a gateway decides that requests to an administrative path are refused, and an application server decides which handler actually runs. If those two components normalise the request differently, a request can look forbidden to one and ordinary to the other, or the reverse.

The most productive family exploits the header. Several forwarding headers exist specifically so a proxy can tell a back end what the original request was, and where a back end trusts one of those headers to determine the route while the front end applies its rules to the literal path, you can be refused on one path and served another.

The second family exploits normalisation. Trailing slashes, case, encoded characters, doubled separators, and path segment tricks can all produce two strings that one component considers different and the other considers the same. A third family simply changes the verb, on the basis that the rule was written for GET and the handler accepts more than that.

### Key points

- The rule and the routing usually live in different components
- Forwarding headers let a back end route on something the front end did not check
- Normalisation differences make one path look like two
- Rules written for one verb often miss the others

## What Makes It a Real Finding

The finding is not a status code change. It is reaching protected content. A 200 proves something answered, and the thing that answered is very often an ordinary allowed page that has nothing to do with the resource you were refused.

So the standard of proof is naming the privileged string: something in the response body that the denial withheld and that only an authorised caller should see. A username, an administrative control, a record, a piece of data. If you cannot point at such a string, you have a status code and not a finding.

During this project this section produced three candidates against one target. One was real, returning administrative content to an anonymous caller through a forwarding header. The other two were the ordinary public homepage and about page returned with a header that had done nothing at all.

### Key points

- A changed status code is not access
- Name a string in the body that the denial withheld
- Byte length differing from the denial page proves nothing
- Expect most candidates in this class to be false positives

## Practical tips

- Collect the 403 endpoints first; without them this section has nothing to work on
- Compare bodies, never status codes alone
- Try the successful technique against other protected paths; it usually generalises
- Test every verb, not only GET
- A soft 403 that returns 200 with a denial page will fool status-based tools
- If the interface hides an action, test the endpoint behind it directly

## Further reading

- [PortSwigger - Access Control Vulnerabilities](https://portswigger.net/web-security/access-control): Including the header and method-based bypasses
- [CWE-284: Improper Access Control](https://cwe.mitre.org/data/definitions/284.html): The formal classification for reports
