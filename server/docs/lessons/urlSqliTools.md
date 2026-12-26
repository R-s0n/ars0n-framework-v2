---
title: sqlmap, Ghauri, and SQLiDetector
type: lesson
summary: sqlmap is the exhaustive one, Ghauri is the fast one, and SQLiDetector is the cheap first pass.
---

sqlmap is the exhaustive one, Ghauri is the fast one, and SQLiDetector is the cheap first pass. They disagree often, and the disagreements are informative rather than a sign one of them is broken.

## Three Different Trade-offs

sqlmap is the most thorough SQL injection tool available. It supports a huge range of database systems and techniques, fingerprints the backend, and can escalate all the way to reading files and running commands where the configuration allows. The cost is time: a full run against many vectors takes hours, and its default settings deliberately test less than it is capable of.

Ghauri covers the same core techniques with far less overhead and finishes dramatically faster. It is an excellent second opinion precisely because its internals differ, so a parameter one tool dismisses is sometimes confirmed by the other.

SQLiDetector is not an exploitation tool at all. It sends payloads and matches database error signatures in the response. That makes it fast and useful as a first sweep, but an error signature only means the application surfaced a database exception, which many applications do for entirely non-injectable reasons.

### Key points

- sqlmap: most thorough, slowest, escalates furthest
- Ghauri: same core techniques, much faster, good second opinion
- SQLiDetector: error-signature matching, a first pass not a confirmation
- Disagreement between them is normal and worth investigating

## Two Traps That Report Clean

The first is the session cache. Ghauri caches results keyed by host, so a second run against the same host can return instantly with the cached verdict from the first run, including a verdict produced by a broken earlier configuration. Unless the cache is flushed, you are reading history rather than a scan. This framework now forces a flush on every run; if you run these tools by hand, do it yourself.

The second is the rejected option. These tools validate their arguments and exit before sending anything if one is wrong. A fractional value for an option that only accepts whole seconds is enough. During this project that produced 53 vectors reported clean in forty seconds having sent zero requests, against a target with confirmed SQL injection.

Both traps share one signature: a scan that completes far faster than the work would take. Treat suspicious speed as the primary warning sign, because the finding count will look identical either way.

### Key points

- Flush the session cache or you may be reading an old verdict
- A rejected option means the tool exited without sending a request
- Both look exactly like a fast clean scan
- Compare the runtime against the number of vectors as a sanity check

## Practical tips

- Run SQLiDetector first as a cheap sweep, then the heavier tools on what it flags
- Always flush the session cache between runs, especially after changing settings
- Raise the level and risk settings deliberately when a vector looks promising rather than globally
- Mark the exact injection point when a request has several parameters
- Compare sqlmap and Ghauri on the same vector before dismissing a suspicious parameter
- Check runtime against vector count; a scan that finished too fast tested nothing

## Further reading

- [sqlmap](https://github.com/sqlmapproject/sqlmap): The reference tool, with extensive documentation of its techniques
- [Ghauri](https://github.com/r0oth3x49/ghauri): A faster alternative covering the same core techniques
