---
title: Parameter Discovery Tools - Arjun and x8
type: lesson
summary: Arjun and x8 both discover hidden parameters by sending candidates and detecting response changes, but they differ in speed, accuracy, and technique.
---

Arjun and x8 both discover hidden parameters by sending candidates and detecting response changes, but they differ in speed, accuracy, and technique. This lesson explains how each works and why you run both.

## The Core Idea: Guess, Send, Diff

Every parameter-discovery tool works the same way at heart. It takes a wordlist of likely parameter names, sends them to the endpoint (in the query string, the body, or headers), and compares each response to a baseline. If a candidate parameter changes the response - its length, status code, reflected content, or timing - the tool concludes the backend is actually processing that parameter and reports it.

The challenge is noise. Many applications return slightly different responses every time (timestamps, CSRF tokens, tracking IDs), which can look like a parameter having an effect when it doesn't. The quality of a tool is largely in how well it establishes a stable baseline and filters out this natural variation to avoid false positives.

To keep things fast, tools send parameters in chunks (many at once) and only isolate individual names when a chunk shows an effect - the same trick that lets Arjun test tens of thousands of candidates in a handful of requests.

### Key points

- Send candidate parameter names, compare responses to a baseline
- A response change implies the backend processes that parameter
- The hard part is filtering natural response variation (false positives)
- Chunking lets tools test huge wordlists in few requests

## Three Tools, Three Strengths

Arjun (Python) is the fast, reliable default. It's smart about baselines and chunked diffing, supports GET/POST/JSON/XML, and is accurate enough to trust for most targets. If you run one parameter tool, run Arjun.

x8 (Rust) is the high-precision option. It does careful response comparison, can inject into query, body, or headers, and verifies findings before reporting them - which makes it strong against endpoints whose responses wobble on their own. Use it when you want to cut false positives or test injection points beyond the query string.

A third tool, parameth, was removed after a live run: it compares every response to a single baseline taken at the start, which holds on a static page but not on a JSON API, where ordinary variation and any throttling make every candidate look like a hit. It reported 94,888 parameters on a corpus where Arjun found 2 and x8 found 0. The lesson generalises: a detector that fires on most of the wordlist has measured its own baseline, not the target.

### Key points

- Arjun: fast, accurate default; GET/POST/JSON/XML
- x8: high-precision, verifies findings, injects into query/body/headers
- Run more than one - different tools catch different parameters

### Examples

Discover hidden parameters on an endpoint

```text
arjun -u https://target/api/user -m GET
```

High-precision discovery with verification

```text
x8 -u https://target/api/user -w params.txt
```

## Practical tips

- Start with Arjun; add x8 for precision
- Point tools at endpoints you've prioritized, not the whole inventory
- Provide the target's real parameters as context so the baseline is accurate
- Re-run against POST/JSON endpoints too, not just GET query strings
- Confirm each reported parameter manually before building an attack on it

## Further reading

- [Arjun](https://github.com/s0md3v/Arjun): Fast HTTP parameter discovery
- [x8](https://github.com/Sh1Yo/x8): Hidden parameter discovery with high accuracy
- [PortSwigger - API testing](https://portswigger.net/web-security/api-testing): The response-diffing idea behind parameter discovery
